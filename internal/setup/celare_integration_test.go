package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
)

// Set CONTINUITY_CELARE_BINARY to the absolute path of a trusted release CLI.
// Exercise only local configuration commands. Even the version check uses an
// isolated, nonexistent socket so it cannot reach a running Celare service.
func TestCelareCLIIntegration(t *testing.T) {
	binary := os.Getenv("CONTINUITY_CELARE_BINARY")
	if binary == "" {
		t.Skip("set CONTINUITY_CELARE_BINARY to test against a released Celare CLI")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("CONTINUITY_CELARE_BINARY must be an absolute path")
	}
	if st, err := os.Stat(binary); err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
		t.Fatal("CONTINUITY_CELARE_BINARY must point to an executable file")
	}
	for _, tc := range []struct{ initial, ip, name string }{
		{"fresh", "192.0.2.1", "My VPS"},
		{"empty", "2001:db8::1", "Mac 2"},
		{"starter", "192.0.2.3", "家庭 VPS"},
	} {
		t.Run(tc.initial, func(t *testing.T) {
			home := t.TempDir()
			dir := filepath.Join(home, ".config", "celare")
			file := filepath.Join(dir, "config.toml")
			t.Setenv("HOME", home)
			t.Setenv("CELARE_CONFIG_DIR", dir)
			t.Setenv("CELARE_SOCKET", filepath.Join(home, "absent.sock"))
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			o := options{target: tc.ip, name: tc.name, port: 8443, allPorts: tc.initial == "empty"}
			if err := o.destination(); err != nil {
				t.Fatal(err)
			}
			// Query the binary independently of the setup JSON decoder.
			cli := func(args ...string) json.RawMessage {
				t.Helper()
				cmd := exec.CommandContext(ctx, binary, append([]string{"--json"}, args...)...)
				out, err := cmd.Output()
				var result struct {
					OK   bool
					Data json.RawMessage
				}
				if err != nil || json.Unmarshal(out, &result) != nil || !result.OK {
					t.Fatalf("celare %v failed: %v", args, err)
				}
				return result.Data
			}
			read := func(path string) []byte {
				t.Helper()
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				return data
			}
			switch tc.initial {
			case "empty":
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "starter":
				cli("config", "init")
				before := read(file)
				if err := CheckCelare(ctx, binary, dir, o.name, o.device, o.allPorts); !errors.Is(err, ErrStarterRule) {
					t.Fatalf("expected the default local rule, got %v", err)
				}
				if err := AddProfile(ctx, binary, dir, o.name, o.device, tc.ip, o.port, o.allPorts); !errors.Is(err, ErrStarterRule) || !bytes.Equal(before, read(file)) {
					t.Fatal("setup must leave the original rule untouched until explicitly removed")
				}
				if err := removeStarter(ctx, binary, dir, o, io.Discard); err != nil {
					t.Fatal(err)
				}
				backups, err := filepath.Glob(filepath.Join(dir, "config.before-continuity-*.toml"))
				if err != nil || len(backups) != 1 || !bytes.Equal(before, read(backups[0])) {
					t.Fatal("missing or incorrect starter backup")
				}
				if st, err := os.Stat(backups[0]); err != nil || st.Mode().Perm() != 0600 {
					t.Fatal("starter backup must be private")
				}
			}
			if err := CheckCelare(ctx, binary, dir, o.name, o.device, o.allPorts); err != nil {
				t.Fatal(err)
			}
			if tc.initial == "fresh" {
				if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("preflight created a configuration")
				}
			}
			// On a fresh Mac the identity directory exists before config.toml.
			// Stand in for the VPS by generating a separate fixture certificate.
			if _, err := PrepareDevice(dir, o.device); err != nil {
				t.Fatal(err)
			}
			gateway, _, err := identity.NewPair(tc.ip, 90)
			if err != nil {
				t.Fatal(err)
			}
			if err := SaveGateway(dir, o.device, tc.ip, pem.EncodeToMemory(gateway)); err != nil {
				t.Fatal(err)
			}
			add := func() {
				t.Helper()
				if err := AddProfile(ctx, binary, dir, o.name, o.device, tc.ip, o.port, o.allPorts); err != nil {
					t.Fatal(err)
				}
			}
			add()
			cli("config", "check")
			var shown struct {
				Name string
				Node struct {
					Protocol, Address string
					Port              int
					Packet            struct{ UDP, UDPStream, Extended bool }
				}
			}
			if err := json.Unmarshal(cli("nodes", "show", o.name), &shown); err != nil {
				t.Fatal(err)
			}
			n := shown.Node
			if shown.Name != o.name || n.Protocol != "continuity" || n.Address != tc.ip || n.Port != o.port || !n.Packet.UDP || !n.Packet.UDPStream || n.Packet.Extended != (tc.initial == "empty") {
				t.Fatal("Celare did not parse the expected ordered UDP profile")
			}
			cfg, err := readCelare(dir)
			if err != nil || cfg == nil || len(cfg.Nodes) != 1 || len(cfg.Rules) != 0 {
				t.Fatal("expected one node and no split rules", err)
			}
			before := read(file)
			add()
			cli("config", "check")
			if !bytes.Equal(before, read(file)) {
				t.Fatal("retry changed the configuration")
			}
		})
	}
}
