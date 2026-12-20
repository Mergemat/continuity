package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/url"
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
	for _, tc := range []struct{ initial, ip, name, alternate string }{
		{"fresh", "192.0.2.1", "My VPS", ""},
		{"empty", "2001:db8::1", "Mac 2", ""},
		{"session", "2001:db8::2", "Session", ""},
		{"starter", "192.0.2.3", "家庭 VPS", ""},
		{"custom", "192.0.2.4", "My VPS", ""},
		{"dual4", "192.0.2.1", "Dual 4", "2001:db8::1"},
		{"dual6", "2001:db8::1", "Dual 6", "192.0.2.1"},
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
			o := options{target: tc.ip, name: tc.name, port: 8443, alternate: tc.alternate, allPorts: tc.initial == "dual6" || tc.initial == "empty" || tc.initial == "custom"}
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
			c := celareCLI{binary, dir}
			var version struct{ Version string }
			if err := json.Unmarshal(cli("version"), &version); err != nil {
				t.Fatal(err)
			}
			support := routingSupport(version.Version)
			if tc.initial == "session" {
				if !sessionSupport(version.Version) {
					t.Skip("requires a Session-capable Celare")
				}
				o.session = true
			}
			var original []byte
			wantRules := 0
			switch tc.initial {
			case "fresh", "dual4", "dual6", "session":
				if support == celareSharedRules {
					wantRules = 1
				}
			case "empty":
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "starter", "custom":
				cli("config", "init")
				wantRules = 1
				if tc.initial == "custom" {
					cli("rules", "add", "block", "example.org")
					cli("rules", "add", "direct", "--port", "22")
					cli("rules", "add", "direct", "geosite:cn", "geoip:cn", "--dns", "223.5.5.5")
					cli("rules", "add", "proxy", "example.net", "--dns", "https://8.8.8.8/dns-query")
					wantRules += 4
				}
				original = read(file)
				if support < celareSharedRules {
					want := errNeedsFullTunnel
					if support == celareBasic {
						want = errUpdateCelare
					}
					if err := c.addProfile(ctx, o, tc.ip); !errors.Is(err, want) || !bytes.Equal(original, read(file)) {
						t.Fatal("rules changed before opt-in or wrong compatibility result", err)
					}
					if support == celareBasic {
						return
					}
					o.fullTunnel = true
				}
			}
			if _, err := c.check(ctx, o); err != nil {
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
			ips, wantAlt := tc.ip, ""
			if tc.alternate != "" {
				ips += "," + tc.alternate
				wantAlt = net.JoinHostPort(tc.alternate, "8443")
			}
			gateway, _, err := identity.NewPair(ips, 90)
			if err != nil {
				t.Fatal(err)
			}
			if err := SaveGateway(dir, o.device, tc.ip, pem.EncodeToMemory(gateway)); err != nil {
				t.Fatal(err)
			}
			add := func() {
				t.Helper()
				if err := c.addProfile(ctx, o, tc.ip); err != nil {
					t.Fatal(err)
				}
			}
			add()
			cli("config", "check")
			var shown struct {
				FullTunnel bool
				Name       string
				Node       struct {
					Protocol, Address string
					Port              int
					Packet            struct {
						UDP, UDPStream, Extended, Session bool
						Alternate                         string
					}
				}
			}
			if err := json.Unmarshal(cli("nodes", "show", o.name), &shown); err != nil {
				t.Fatal(err)
			}
			n := shown.Node
			if shown.Name != o.name || n.Protocol != "continuity" || n.Address != tc.ip || n.Port != o.port || n.Packet.Alternate != wantAlt || !n.Packet.UDP || !n.Packet.UDPStream || n.Packet.Extended != o.allPorts || n.Packet.Session != o.session || shown.FullTunnel != o.fullTunnel {
				t.Fatal("Celare did not parse the expected ordered UDP profile")
			}
			cfg, err := readCelare(dir)
			if err != nil || cfg == nil || len(cfg.Nodes) != 1 || len(cfg.Rules) != wantRules || cfg.fullTunnel(o.name) != o.fullTunnel || !bytes.HasPrefix(read(file), bytes.TrimRight(original, "\n")) {
				t.Fatal("expected one node and the original routing policy", err)
			}
			u, err := url.Parse(cfg.Nodes[0].Link)
			if err != nil || u.RawQuery != o.profileQuery() || u.Query().Get("alt") != wantAlt {
				t.Fatal("unexpected serialized profile query")
			}
			if _, err := existingPairing(dir, &o); err != nil {
				t.Fatal("saved profile cannot be reused", err)
			}
			before := read(file)
			if o.fullTunnel {
				shared := o
				shared.fullTunnel = false
				if err := c.addProfile(ctx, shared, tc.ip); !errors.Is(err, errRoutingMismatch) {
					t.Fatal("retry accepted an implicit full tunnel", err)
				}
			}
			add()
			cli("config", "check")
			if !bytes.Equal(before, read(file)) {
				t.Fatal("retry changed the configuration")
			}
		})
	}
}
