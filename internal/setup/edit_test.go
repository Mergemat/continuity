package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/relay"
)

func TestFlowSettings(t *testing.T) {
	o, err := parseOptions([]string{"192.0.2.1", "--alternate", "2001:db8::1", "--prefer", "ipv6", "--cover", "Store.Example:1234", "--dns", "https://[2606:4700:4700::1111]/dns-query"})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(o.link(o.address))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("cover") != "store.example" || q.Get("cover_port") != "1234" || q.Get("prefer") != "ipv6" || q.Get("dns") != o.dns || o.coverDest() != "store.example:1234" {
		t.Fatal(q)
	}
	for _, flag := range []string{"--prefer=ipv4", "--prefer=bad", "--alternate=none", "--dns=http://1.1.1.1/dns-query", "--dns=https://127.0.0.1/dns-query", "--dns=https://10.1.2.3/dns-query", "--dns=https://dns.example/dns-query", "--dns=https://1.1.1.1/dns-query?bad", "--cover=https://example.com", "--cover=example.com:65536", "--cover=example.com:0", "--cover=example.com:080"} {
		if _, err := parseOptions([]string{"192.0.2.1", flag}); err == nil {
			t.Errorf("accepted %s", flag)
		}
	}
}

func TestEditDelta(t *testing.T) {
	var p savedProfile
	p.FullTunnel = true
	p.Node.Packet.Flow = true
	p.Node.Packet.Prefer = "ipv6"
	p.Node.Packet.CoverSNI = "example.org"
	p.Node.Packet.CoverPort = 8443
	p.Node.Packet.DNS = "https://9.9.9.9/dns-query"
	old := options{device: "device", address: "192.0.2.1", alternate: "2001:db8::1", port: 8444, allPorts: true}
	edit := func(args ...string) (options, *gatewayEdit) {
		t.Helper()
		in, err := parseArgs(append([]string{"alias", "--name", "Home"}, args...), &Editor{})
		if err != nil {
			t.Fatal(err)
		}
		o, e, err := in.edited(p, old)
		if err != nil {
			t.Fatal(err)
		}
		return o, e
	}
	o, e := edit("--dns=default", "--prefer=auto", "--full-tunnel=false")
	if e != nil || o.fullTunnel || !o.allPorts || o.prefer != "" || o.dns != "" || o.coverDest() != "example.org:8443" || o.altEndpoint() != "[2001:db8::1]:8444" {
		t.Fatal(o, e)
	}
	o, e = edit("--alternate=none", "--address=192.0.2.2", "--port=9443", "--all-ports=false")
	if e == nil || e.CoverDest != nil || e.AllPorts || e.Port != 9443 || e.Address != "192.0.2.2" || e.Alternate != "" || o.prefer != "" || !o.fullTunnel || o.device != "device" || !strings.Contains(o.link(o.address), "service_port=8444") {
		t.Fatal(o, e)
	}
	_, e = edit("--cover=default")
	if e == nil || e.CoverDest == nil || *e.CoverDest != "" {
		t.Fatal(e)
	}
	if _, err := parseArgs([]string{"alias", "--name", "Home", "--check", "--port=9443"}, &Editor{}); err == nil {
		t.Fatal("allowed upgrade flags during edit")
	}
}

func TestEditManagedConfig(t *testing.T) {
	raw := []byte(`{"identity":"gateway","listen":"0.0.0.0:8444","cover_dest":"example.org:9443","devices":[{"certificate":"device.pem","udp":true,"limit":12}],"datagrams":true}`)
	i := installation{}
	r := request{Address: "192.0.2.1", Port: 8444}
	if out, err := i.replacement(r, raw); err != nil || out != nil {
		t.Fatal("upgrade must preserve existing custom cover", err)
	}
	r.Edit = &gatewayEdit{Address: r.Address, Alternate: "2001:db8::4", Port: 9443, AllPorts: true}
	check := func(cover string) {
		t.Helper()
		out, err := i.replacement(r, raw)
		if err != nil {
			t.Fatal(err)
		}
		var cfg relay.ServerConfig
		if json.Unmarshal(out, &cfg) != nil || cfg.CoverDest != cover || cfg.Listen != "[::]:9443" || !cfg.Datagrams || cfg.Devices[0].Limit != 12 || cfg.Devices[0].UDPPorts != "1-52,54-65535" || cfg.Devices[0].TCPPorts != cfg.Devices[0].UDPPorts {
			t.Fatal(string(out))
		}
	}
	check("example.org:9443")
	next := "other.example:443"
	r.Edit.CoverDest = &next
	check(next)
	next = ""
	check(next)
	next = "https://invalid.example"
	if _, err := i.replacement(r, raw); !errors.Is(err, notManaged) {
		t.Fatal("invalid remote cover accepted")
	}
}

func TestReaddressAndRestore(t *testing.T) {
	dir := t.TempDir()
	id := filepath.Join(dir, "gateway")
	if err := identity.Write(id, "192.0.2.1", io.Discard); err != nil {
		t.Fatal(err)
	}
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	original, key := read(id+".pem"), read(id+".key")
	pin, err := identity.Readdress(id, "192.0.2.1", "2001:db8::1")
	if err != nil || checkReissue(original, pin, "192.0.2.1", "2001:db8::1") != nil {
		t.Fatal("valid reissue failed", err)
	}
	if err := identity.Write(id+"2", "192.0.2.1,2001:db8::1", io.Discard); err != nil {
		t.Fatal(err)
	}
	if checkReissue(original, read(id+"2.pem"), "192.0.2.1", "2001:db8::1") == nil {
		t.Fatal("accepted a different key")
	}
	i := installation{binary: filepath.Join(dir, "bin"), config: filepath.Join(dir, "server.json")}
	if err := os.WriteFile(i.config, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	restart := func() error { return nil }
	trial := func() bool {
		if !bytes.Equal(read(id+".pem"), pin) || string(read(i.config)) != "next" {
			t.Fatal("incomplete staged state")
		}
		return false
	}
	if state := i.apply("", []byte("next"), pin, restart, trial); state != "restored" {
		t.Fatal(state)
	}
	if !bytes.Equal(read(id+".pem"), original) || !bytes.Equal(read(id+".key"), key) || string(read(i.config)) != "old" {
		t.Fatal("rollback did not restore identity and config")
	}
	if err := replacePin(id+".pem", original, pin); err != nil {
		t.Fatal(err)
	}
	if err := replacePin(id+".pem", original, pin); !errors.Is(err, savedMismatch) {
		t.Fatal("overwrote changed pin")
	}
}

// Exercise the full Mac-side preflight with a private test directory. A local
// settings edit must never try to read a gateway bundle or open SSH.
func TestLocalEditWithoutGateway(t *testing.T) {
	c := celare{dir: t.TempDir()}
	c.binary = filepath.Join(c.dir, "celare")
	script := `#!/bin/sh
case "$2 $3" in
  'nodes list') body='[{"name":"Home","protocol":"continuity","source":"config"}]' ;;
  'nodes show') body='{"name":"Home","source":"config","node":{"address":"192.0.2.1","port":8444,"protocol":"continuity","username":"dev","packet":{"flow":true,"udp":true,"extended":true,"coverSNI":"old.example"}}}' ;;
  'status ') body='{"state":"down"}' ;;
  'config check') body='{}' ;;
  *) exit 2 ;;
esac
echo '{"ok":true,"data":'"${body}"'}'
`
	if err := os.WriteFile(c.binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(c.dir, "continuity", "dev")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := identity.Write(filepath.Join(dir, "device"), "127.0.0.1", io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := identity.Write(filepath.Join(dir, "gateway"), "192.0.2.1", io.Discard); err != nil {
		t.Fatal(err)
	}
	called := false
	editor := &Editor{Dir: c.dir, VerifySave: func(ctx context.Context, name, link string, full bool, recheck func() error) (func() error, error) {
		called = true
		u, err := url.Parse(link)
		if err != nil || u.Query().Get("dns") != "https://9.9.9.9/dns-query" || u.Query().Get("ports") != "1" || u.Query().Get("cover") != "old.example" || u.Query().Has("cover_port") || name != "Home" || full {
			t.Fatal("changed unrelated settings", link)
		}
		return func() error { return nil }, recheck()
	}}
	o, err := parseArgs([]string{"ssh-alias", "--name", "Home", "--dns", "https://9.9.9.9/dns-query"}, editor)
	if err != nil {
		t.Fatal(err)
	}
	if err = o.update(t.Context(), c, "no-gateway", func(int, string) {}); err != nil || !called {
		t.Fatal("local edit failed", err)
	}
}
