package setup

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/buildinfo"
)

func TestDualPlan(t *testing.T) {
	for _, args := range [][]string{
		{"192.0.2.1", "--alternate", "2001:0DB8:0000::1"},
		{"--alternate=192.0.2.1", "root@[2001:db8::1]", "--upgrade-gateway"},
		{"alias", "--address=192.0.2.1", "--alternate=2001:db8::1"},
	} {
		var out bytes.Buffer
		if err := Run(t.Context(), append(args, "--dry-run"), nil, &out); err != nil ||
			!strings.Contains(out.String(), "192.0.2.1") || !strings.Contains(out.String(), "2001:db8::1") ||
			strings.Count(out.String(), "TCP + UDP 8443") != 2 {
			t.Errorf("plan %v: %v %s", args, err, &out)
		}
	}
	bad := [][]string{
		{"alias", "--alternate=2001:db8::1"},
		{"192.0.2.1", "--address=192.0.2.2", "--alternate=2001:db8::1"},
		{"alias", "--address=192.0.2.1", "--alternate=192.0.2.2"},
		{"2001:db8::1", "--alternate=2001:db8::2"},
		{"192.0.2.1", "--alternate=2001:db8::1", "--alternate=2001:db8::1"},
	}
	for _, ip := range []string{"", "example.org", "[2001:db8::1]:8443", "::", "::1", "2001:db8::1%en0", "64:ff9b::c000:201", "2001::1", "2001:1ff::1", "2002::1", "::ffff:192.0.2.1", "fe80::1", "fd00::1", "ff02::1", "2001:db8::1'"} {
		bad = append(bad, []string{"192.0.2.1", "--alternate=" + ip})
	}
	for _, ip := range []string{"0.0.0.0", "0.0.0.1", "192.0.0.1", "192.88.99.1", "198.18.0.1", "240.0.0.1", "127.0.0.1", "10.0.0.1", "172.31.0.1", "192.168.0.1", "100.64.0.1", "100.127.255.254", "169.254.1.2", "224.0.0.1", "255.255.255.255"} {
		bad = append(bad, []string{"2001:db8::1", "--alternate=" + ip}, []string{"alias", "--address=" + ip, "--alternate=2001:db8::1"})
	}
	for _, args := range bad {
		var out bytes.Buffer
		if err := Run(t.Context(), append(args, "--dry-run"), nil, &out); err == nil || out.Len() != 0 {
			t.Errorf("accepted %v", args)
		}
	}
	// Preserve the established single-address NAT setup.
	if err := Run(t.Context(), []string{"10.0.0.1", "--address=192.0.2.1", "--dry-run"}, nil, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
}

func TestDualAppArguments(t *testing.T) {
	for _, host := range []string{"2001:db8::1", "[2001:0DB8::1]", "root@2001:db8::1", "root@[2001:0DB8::1]", "custom@[2001:0DB8::1]"} {
		o, err := parseOptions([]string{host, "--name", "Home", "--port", "8443", "--alternate", "192.0.2.1", "--yes", "--app"})
		if err != nil || o.destination() != nil || o.address != "2001:db8::1" || o.alternate != "192.0.2.1" {
			t.Errorf("invalid app target %q", host)
			continue
		}
		user, _, explicit := strings.Cut(host, "@")
		if !explicit {
			user = "root"
		}
		if o.target != user+"@2001:db8::1" {
			t.Errorf("changed login or retained brackets for %q", host)
		}
	}
}

func dualOptions(t *testing.T) options {
	t.Helper()
	preserveSetupBuildInfo(t)
	buildinfo.Version = upgradeRelease
	buildinfo.LinuxAMD64SHA256, buildinfo.LinuxARM64SHA256 = strings.Repeat("a", 64), strings.Repeat("b", 64)
	buildinfo.LinuxAMD64BinarySHA256, buildinfo.LinuxARM64BinarySHA256 = strings.Repeat("c", 64), strings.Repeat("d", 64)
	o, err := parseOptions([]string{"alias", "--address=2001:0db8::1", "--alternate=192.0.2.1", "--all-ports", "--name=Home", "--port=9443"})
	if err != nil || o.destination() != nil {
		t.Fatal("invalid fixture", err)
	}
	if o.device != "mac-6cded0c7d488ec77" { // SHA-256("alias/0/9443")[:8]
		t.Fatal("changed device ID")
	}
	return o
}

func dualReceipt(data []byte) []byte {
	return []byte("CONTINUITY_READY 2001:db8::1 9443 " + base64.StdEncoding.EncodeToString(data))
}

func TestDualRetryAndUpgrade(t *testing.T) {
	bin, dir := newCelareTest(t)
	c := celareCLI{bin, dir}
	original := dualOptions(t)
	o := original
	device, err := firstPairing(dir, &o)
	if err != nil {
		t.Fatal(err)
	}
	// Fixture SAN order is the reverse of the selected primary.
	cert, _ := deviceTestPair(t, nil)
	body, err := script(o, device)
	if err != nil || !strings.Contains(body, "address='2001:db8::1'\nalternate='192.0.2.1'\n") {
		t.Fatal("missing explicit IPs", err)
	}
	ep, err := readEndpoint(o, dualReceipt(cert))
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveGateway(dir, o.device, ep.ip, ep.pem); err != nil {
		t.Fatal(err)
	}
	// Interrupted after pinning, before profile creation.
	changed := original
	changed.alternate = ""
	if _, err := firstPairing(dir, &changed); err == nil {
		t.Fatal("dropped alternate on interrupted setup")
	}
	if retry, err := firstPairing(dir, &o); err != nil || !bytes.Equal(retry, device) || o.pinned == nil {
		t.Fatal("interrupted retry", err)
	}
	if err := c.addProfile(t.Context(), o, ep.ip); err != nil {
		t.Fatal(err)
	}
	if err := c.probe(t.Context(), o.name, &o.fullTunnel); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.toml")
	before := readCelareTestFile(t, path)
	pin := fmt.Sprintf("gateway_pin='%x'", sha256.Sum256(append([]byte(ep.ip+"\n"), cert...)))
	for _, upgrade := range []bool{false, true} {
		retry := original
		retry.upgrade = upgrade
		if !upgrade {
			state, err := c.check(t.Context(), retry)
			if err != nil || !state.previous.IsValid() {
				t.Fatal("saved profile not found", err)
			}
			retry.previous = state.previous
		}
		local, err := existingPairing(dir, &retry)
		if err != nil || !bytes.Equal(local, device) {
			t.Fatal("lost original identity", err)
		}
		body, err := script(retry, local)
		if err != nil || !strings.Contains(body, pin) || !strings.Contains(body, fmt.Sprintf("upgrade_gateway='%t'", upgrade)) {
			t.Fatal("wrong pin or upgrade mode", err)
		}
		if _, err := readEndpoint(retry, dualReceipt(cert)); err != nil {
			t.Fatal(err)
		}
		replaced, _ := deviceTestPair(t, nil)
		if _, err := readEndpoint(retry, dualReceipt(replaced)); err == nil {
			t.Fatal("accepted replacement certificate")
		}
		if !upgrade {
			if err := c.addProfile(t.Context(), retry, ep.ip); err != nil {
				t.Fatal(err)
			}
		}
		for _, alt := range []string{"", "192.0.2.2"} {
			bad := retry
			bad.alternate = alt
			if _, err := script(bad, local); err == nil {
				t.Fatal("changed pinned addresses before SSH")
			}
			if _, err := existingPairing(dir, &bad); err == nil {
				t.Fatal("changed saved alternate")
			}
			if err := c.addProfile(t.Context(), bad, ep.ip); err == nil {
				t.Fatal("rewrote saved profile")
			}
		}
	}
	if readCelareTestFile(t, path) != before {
		t.Fatal("mutated profile")
	}
	// A retry cannot silently restore a deleted profile.
	retry := original
	state, err := c.check(t.Context(), retry)
	if err != nil || !state.previous.IsValid() {
		t.Fatal("missing saved profile", err)
	}
	retry.previous = state.previous
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := c.addProfile(t.Context(), retry, ep.ip); err == nil {
		t.Fatal("recreated deleted profile")
	}
	// An old single-IP pairing cannot be expanded just by adding the flag.
	single := original
	single.alternate = ""
	putCelareConfig(t, dir, strings.Replace(before, original.profileQuery(), single.profileQuery(), 1))
	if _, err := existingPairing(dir, &original); err == nil {
		t.Fatal("accepted a single-address profile")
	}
	if _, err := existingPairing(dir, &single); err == nil {
		t.Fatal("ignored a second SAN with a single-address profile")
	}
}

func TestDualGatewayVerification(t *testing.T) {
	o := dualOptions(t)
	dir := t.TempDir()
	device, err := PrepareDevice(dir, o.device)
	if err != nil {
		t.Fatal(err)
	}
	putCelareConfig(t, dir, fmt.Sprintf("[[node]]\nname='Home'\nlink='continuity://%s@[2001:db8::1]:9443?%s'\n", o.device, o.profileQuery()))
	for name, mutate := range map[string]func(*x509.Certificate){
		"missing":     func(c *x509.Certificate) { c.IPAddresses = c.IPAddresses[1:] },
		"wrong":       func(c *x509.Certificate) { c.IPAddresses[0] = net.ParseIP("192.0.2.2") },
		"dns":         func(c *x509.Certificate) { c.DNSNames = []string{"example.invalid"} },
		"extra":       func(c *x509.Certificate) { c.IPAddresses = append(c.IPAddresses, net.ParseIP("192.0.2.2")) },
		"duplicate":   func(c *x509.Certificate) { c.IPAddresses[0] = c.IPAddresses[1] },
		"expired":     func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) },
		"future":      func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Hour) },
		"client-only": func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} },
	} {
		t.Run(name, func(t *testing.T) {
			cert, _ := deviceTestPair(t, mutate)
			if _, err := readEndpoint(o, dualReceipt(cert)); err == nil {
				t.Fatal("accepted invalid receipt")
			}
			if err := os.WriteFile(filepath.Join(dir, "continuity", o.device, "gateway.pem"), cert, 0600); err != nil {
				t.Fatal(err)
			}
			saved := o
			if _, err := existingPairing(dir, &saved); err == nil {
				t.Fatal("accepted invalid saved gateway")
			}
		})
	}
	serverOnly, _ := deviceTestPair(t, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} })
	if _, err := script(o, serverOnly); err == nil {
		t.Fatal("accepted a gateway-only certificate for the device")
	}
	o.alternate = "192.0.2.1'\nid"
	if _, err := script(o, device); err == nil {
		t.Fatal("unsafe alternate in installer")
	}
}

func TestDualProfileValidation(t *testing.T) {
	dir := t.TempDir()
	for _, alt := range []string{"", "[2001:db8::1]", "[2001:db8::1]:9443", "192.0.2.2:8443", "[fd00::1]:8443", "[2001:db8::1]:8443&alt=[2001:db8::1]:8443"} {
		query := "alt=" + strings.ReplaceAll(url.QueryEscape(alt), "%26alt%3D", "&alt=") + "&stream=1&udp=1"
		putCelareConfig(t, dir, fmt.Sprintf("[[node]]\nname='Home'\nlink='continuity://mac@192.0.2.1:8443?%s'\n", query))
		cfg, err := readCelare(dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cfg.profile("Home", "", ""); err == nil {
			t.Errorf("accepted %q for standalone probe", alt)
		}
	}
}
