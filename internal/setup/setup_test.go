package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mergemat/continuity/internal/relay"
)

func TestSetupArguments(t *testing.T) {
	for _, args := range [][]string{{"bad;id"}, {"user:x@host"}, {"-oProxyCommand=id"}, {"root@-host"}, {"--yes", "bob@vps@other"}, {"localhost:22"}, {"127.0.0.1"}, {"vps", "--session"}, {"vps", "--app"}, {"vps", "--port", "1023"}, {"vps", "--alternate", "2001:db8::1"}, {"192.0.2.1", "--alternate", "192.0.2.2"}} {
		if _, err := parseOptions(args); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	o, err := parseOptions([]string{"[2001:db8::1]", "--alternate", "192.0.2.1", "--name", "My VPS", "--yes", "--app"})
	if err != nil || o.target != "root@2001:db8::1" || o.altEndpoint() != "192.0.2.1:8444" {
		t.Fatalf("%+v %v", o, err)
	}
	alias, err := parseOptions([]string{"home-vps"})
	if err != nil || alias.target != "home-vps" || alias.address != "" {
		t.Fatal("SSH alias changed")
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestPairRetryAndConflicts(t *testing.T) {
	base, units, local := t.TempDir(), t.TempDir(), t.TempDir()
	o, err := parseOptions([]string{"192.0.2.1", "--port", fmt.Sprint(freePort(t)), "--all-ports"})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(local, o.device)
	if _, err = o.deviceRequest(dir, true); err == nil {
		t.Fatal("regenerated a saved device")
	}
	req, err := o.deviceRequest(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(req.Device, []byte("PRIVATE")) {
		t.Fatal("private material in request")
	}
	ctl := func(...string) error { return nil }
	// Simulate a lost SSH session after the files have been committed.
	interrupted := errors.New("disconnected")
	if _, err = req.install(base, units, func(...string) error { return interrupted }); !errors.Is(err, interrupted) {
		t.Fatal(err)
	}
	reply, err := req.install(base, units, ctl)
	if err != nil {
		t.Fatal(err)
	}
	if err = accept(dir, req, reply); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(base, fmt.Sprintf("continuity-flow-%d", o.port), "server.json")
	raw, err := os.ReadFile(cfgFile)
	var cfg relay.ServerConfig
	if err != nil || json.Unmarshal(raw, &cfg) != nil || !cfg.Datagrams || len(cfg.Devices) != 1 || !cfg.Devices[0].UDP || cfg.Devices[0].TCPPorts != "1-52,54-65535" {
		t.Fatal("wrong grant")
	}
	again, err := o.deviceRequest(dir, true)
	if err != nil || !bytes.Equal(again.Device, req.Device) || !bytes.Equal(again.Pin, reply.Gateway) {
		t.Fatalf("identity changed on retry: %v", err)
	}
	if _, err = again.install(base, units, ctl); err != nil {
		t.Fatal(err)
	}
	other, err := o.deviceRequest(filepath.Join(local, "other"), false)
	if err != nil {
		t.Fatal(err)
	}
	wrongPin, wrongGrant := again, again
	wrongPin.Pin = other.Device
	wrongGrant.AllPorts = false
	for _, bad := range []request{other, wrongPin, wrongGrant} {
		if _, err = bad.install(base, units, ctl); !errors.Is(err, ErrPortTaken) {
			t.Fatalf("conflicting pairing: %v", err)
		}
	}
	if err = accept(dir, wrongPin, reply); err == nil {
		t.Fatal("silently replaced pin")
	}
	if _, err = certificate(append(reply.Gateway, []byte("other")...)); err == nil {
		t.Fatal("forwarded extra data")
	}
}

func TestOccupiedUDPPort(t *testing.T) {
	addr, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer addr.Close()
	if available(addr.LocalAddr().String()) == nil {
		t.Fatal("accepted occupied UDP port")
	}
}

func TestProbeNeedsOneMatchingSuccess(t *testing.T) {
	dir := t.TempDir()
	c := celare{filepath.Join(dir, "celare"), dir}
	for _, result := range []string{`[]`, `[{"node":"Other","ok":true}]`, `[{"node":"Home","ok":false}]`, `[{"node":"Home","ok":true},{"node":"Home","ok":true}]`, `[{"node":"Home","ok":true}]`} {
		script := "#!/bin/sh\necho '{\"ok\":true,\"data\":{\"results\":" + result + "}}'\n"
		if err := os.WriteFile(c.binary, []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
		if err := c.test(context.Background(), "Home"); (err == nil) != (result == `[{"node":"Home","ok":true}]`) {
			t.Errorf("%s: %v", result, err)
		}
	}
}

// Optional integration check against the actual Celare CLI, with isolated
// config and daemon paths. It never launches a tunnel.
func TestCelareProfile(t *testing.T) {
	binary := os.Getenv("CONTINUITY_TEST_CELARE")
	if binary == "" {
		t.Skip("set CONTINUITY_TEST_CELARE to test the bundled CLI")
	}
	t.Setenv("CELARE_SOCKET", filepath.Join(t.TempDir(), "unused"))
	c := celare{binary, t.TempDir()}
	ctx := t.Context()
	o, err := parseOptions([]string{"192.0.2.1", "--name", "Test Home", "--alternate", "2001:db8::1", "--all-ports", "--prefer", "ipv6", "--cover", "example.org:8443", "--dns", "https://9.9.9.9/dns-query"})
	if err != nil {
		t.Fatal(err)
	}
	if err = c.add(ctx, o, o.address); err != nil {
		t.Fatal(err)
	}
	got, err := c.profile(ctx, o)
	if err != nil || got != o.address {
		t.Fatalf("missing profile %s: %v", got, err)
	}
	raw, _ := os.ReadFile(filepath.Join(c.dir, "config.toml"))
	if !strings.Contains(string(raw), "flow=1") || strings.Contains(string(raw), "session=") {
		t.Fatal("not a Flow link")
	}
	saved, err := c.loadProfile(ctx, o.name)
	if err != nil || saved.Node.Packet.CoverPort != 8443 || saved.Node.Packet.Prefer != "ipv6" || saved.Node.Packet.DNS != o.dns {
		t.Fatal("settings did not round-trip through Celare", err)
	}
	o.allPorts = false
	if _, err = c.profile(ctx, o); !errors.Is(err, profileTaken) {
		t.Fatal("failed to detect access mismatch")
	}
}
