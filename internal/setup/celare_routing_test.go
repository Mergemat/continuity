package setup

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sharedCelareVersion = `{"ok":true,"data":{"version":"0.4.0","xray":"26.11.9"},"next":[]}`

const sharedCelareRules = `
# Preserve this order and these DNS overrides.
[[rule]]
name = "local"
action = "direct"
domains = ["geosite:cn"]
ips = ["geoip:cn"]
dns = "223.5.5.5"

[[rule]]
action = "proxy"
domains = ["domain:example.org"]
dns = "https://[2606:4700:4700::1111]:443/dns-query"

[[rule]]
action = "block"
port = "22,25,1000-2000"
network = "tcp"
`

func TestCelareSharedRouting(t *testing.T) {
	for _, action := range []string{"proxy", "direct", "block"} {
		t.Run(action, func(t *testing.T) {
			bin, dir := newCelareTest(t)
			t.Setenv("TEST_VERSION", sharedCelareVersion)
			c := celareCLI{bin, dir}
			o := options{name: "Home", device: "mac", port: 443, yes: true}
			initial := strings.Replace(celareDefaults, "proxy", action, 1) + sharedCelareRules +
				"\n[[node]]\nname = 'Other'\nlink = 'continuity://other@192.0.2.2:8443?stream=1&udp=1'\nfull_tunnel = true\n"
			path := putCelareConfig(t, dir, initial)
			var out bytes.Buffer
			if err := chooseRouting(t.Context(), c, &o, bufio.NewReader(strings.NewReader("")), &out); err != nil || o.fullTunnel || out.Len() != 0 {
				t.Fatal("expected shared rules with no prompt", err, out.String())
			}
			add := func() error { return c.addProfile(t.Context(), o, "192.0.2.1") }
			if err := add(); err != nil {
				t.Fatal(err)
			}
			saved := readCelareTestFile(t, path)
			if !strings.HasPrefix(saved, initial) || strings.Count(saved, "full_tunnel") != 1 {
				t.Fatal("shared rules or profile mode changed")
			}
			if err := ProbeProfile(t.Context(), bin, dir, o.name); err != nil {
				t.Fatal(err)
			}
			if err := add(); err != nil || readCelareTestFile(t, path) != saved {
				t.Fatal("retry changed settings", err)
			}
			o.fullTunnel = true
			if err := add(); err == nil || readCelareTestFile(t, path) != saved {
				t.Fatal("flipped an existing shared profile to full tunnel")
			}
			if actions := readCelareTestFile(t, os.Getenv("TEST_LOG")); strings.Count(actions, "nodes add") != 1 || strings.Contains(actions, "--full-tunnel") {
				t.Fatal(actions)
			}
		})
	}
}

func TestCelareSharedFreshAndExplicit(t *testing.T) {
	for _, full := range []bool{false, true} {
		bin, dir := newCelareTest(t)
		t.Setenv("TEST_VERSION", sharedCelareVersion)
		// A fresh Mac has no service yet. Saving a profile does not start one.
		t.Setenv("TEST_STATUS", `{"ok":false,"error":{"code":"daemon_unreachable"}}`)
		o := options{name: "Home", device: "mac", port: 443, fullTunnel: full}
		c := celareCLI{bin, dir}
		if err := c.addProfile(t.Context(), o, "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "config.toml")
		saved := readCelareTestFile(t, path)
		if !strings.HasPrefix(saved, celareStarter) || strings.Contains(saved, "full_tunnel = true") != full {
			t.Fatal("missing starter rule or incorrect routing mode")
		}
		state, err := c.check(t.Context(), o)
		if err != nil || state.fullTunnel != full || readCelareTestFile(t, path) != saved {
			t.Fatal("retry lost existing mode", err)
		}
	}
}

func TestCelareRoutingMismatch(t *testing.T) {
	for _, tc := range []struct {
		name                string
		savedFull, yes, app bool
		hint                string
	}{
		{"interactive", true, false, false, "including blocks"},
		{"unattended", true, true, false, "with --full-tunnel"},
		{"app-shared", true, true, true, "with --full-tunnel"},
		{"app-full", false, true, true, "without --full-tunnel"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin, dir := newCelareTest(t)
			t.Setenv("TEST_VERSION", sharedCelareVersion)
			c := celareCLI{bin, dir}
			o := options{name: "Home", device: "mac", port: 443, yes: tc.yes, app: tc.app, fullTunnel: !tc.savedFull}
			saved := celareDefaults + sharedCelareRules + celareProfile
			if tc.savedFull {
				saved += "full_tunnel = true\n"
			}
			file := putCelareConfig(t, dir, saved)
			var out bytes.Buffer
			in := bufio.NewReader(strings.NewReader("yes\n"))
			err := chooseRouting(t.Context(), c, &o, in, &out)
			if !errors.Is(err, errRoutingMismatch) || !strings.Contains(err.Error(), tc.hint) || o.fullTunnel == tc.savedFull || out.Len() != 0 {
				t.Fatal("existing mode must not change the request or trigger a creation prompt", err, out.String())
			}
			if tc.app {
				err := appRun(&out, func(func(int, string)) error {
					return chooseRouting(t.Context(), c, &o, in, &out)
				})
				if err == nil || out.String() != "[error:routing_mismatch]\n" {
					t.Fatal("unexpected app response", err, out.String())
				}
			}
			// The file can change after initial preflight or while SSH runs.
			if err := c.addProfile(t.Context(), o, "192.0.2.1"); !errors.Is(err, errRoutingMismatch) {
				t.Fatal("save missed a routing change", err)
			}
			if err := c.probe(t.Context(), o.name, &o.fullTunnel); !errors.Is(err, errRoutingMismatch) {
				t.Fatal("probe missed a routing change", err)
			}
			o.fullTunnel = tc.savedFull
			if err := c.addProfile(t.Context(), o, "192.0.2.1"); err != nil {
				t.Fatal("retry with matching mode failed", err)
			}
			if readCelareTestFile(t, file) != saved || strings.Contains(readCelareTestFile(t, os.Getenv("TEST_LOG")), "nodes ") {
				t.Fatal("unexpected profile write or probe")
			}
		})
	}
}

func TestCelareSharedVersionGuard(t *testing.T) {
	bin, dir := newCelareTest(t)
	c := celareCLI{bin, dir}
	o := options{name: "Home", device: "mac", port: 443, yes: true}
	path := putCelareConfig(t, dir, celareStarter)
	t.Setenv("TEST_VERSION", sharedCelareVersion)
	if _, err := c.check(t.Context(), o); err != nil {
		t.Fatal(err)
	}
	// The CLI, daemon or configuration may change while SSH is in progress.
	for _, tc := range []struct {
		version, status string
		want            error
	}{
		{`{"ok":true,"data":{"version":"0.3.0"}}`, "", errUpdateCelare},
		{`{"ok":true,"data":{"version":"0.3.1"}}`, "", errNeedsFullTunnel},
		{`{"ok":true,"data":{"version":"0.3.2"}}`, "", errNeedsFullTunnel},
		{`{"ok":true,"data":{"version":"0.4.0-rc.1"}}`, "", errUpdateCelare},
		{`{"ok":true,"data":{"xray":"0.4.0"}}`, "", errUpdateCelare},
		{`{"ok":true,"data":{"version":"0.4.0"},"next":["celare service install"]}`, "", errServiceOutdated},
		{sharedCelareVersion, `{"ok":true,"data":{"version":"0.3.2"}}`, errServiceOutdated},
		{sharedCelareVersion, `{"ok":true,"data":{"state":"up"}}`, errServiceOutdated},
		{sharedCelareVersion, `{"ok":false,"error":{"code":"SECRET"}}`, errServiceOutdated},
	} {
		t.Setenv("TEST_VERSION", tc.version)
		t.Setenv("TEST_STATUS", tc.status)
		if err := c.addProfile(t.Context(), o, "192.0.2.1"); !errors.Is(err, tc.want) || readCelareTestFile(t, path) != celareStarter {
			t.Errorf("version %s, status %s: got %v, want %v", tc.version, tc.status, err, tc.want)
		}
		putCelareConfig(t, dir, celareStarter+celareProfile)
		if err := ProbeProfile(t.Context(), bin, dir, o.name); !errors.Is(err, tc.want) {
			t.Errorf("probe: %v, want %v", err, tc.want)
		}
		putCelareConfig(t, dir, celareStarter)
	}
	if actions := readCelareTestFile(t, os.Getenv("TEST_LOG")); strings.Contains(actions, "nodes ") {
		t.Fatal("tried to add or probe an incompatible profile", actions)
	}
}

func TestCelareSharedDNSConsent(t *testing.T) {
	bin, dir := newCelareTest(t)
	t.Setenv("TEST_VERSION", sharedCelareVersion)
	c := celareCLI{bin, dir}
	for _, cfg := range []string{
		`dns = ["1.1.1.1"]`,
		`dns = ["https://dns.example/dns-query"]`,
		`dns = ["https://192.168.1.1/dns-query"]`,
		`dns = ["https://1.1.1.1:8443/dns-query"]`,
		`dns = ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"]`,
		`dns = ["https://1.1.1.1:/dns-query"]`,
		`dns = ["https://[1.1.1.1]/dns-query"]`,
		`dns = ["https://2606:4700:4700::1111:443/dns-query"]`,
		`dns = ["https://1.1.1.1/%64ns-query"]`,
		`dns = ["https://1.1.1.1/dns-query?"]`,
		`dns = ["https://1.1.1.1/dns-query#"]`,
		strings.Replace(sharedCelareRules, "direct", "proxy", 1),
		strings.Replace(sharedCelareRules, "https://[2606:4700:4700::1111]:443/dns-query", "tcp://8.8.8.8:53", 1),
	} {
		path := putCelareConfig(t, dir, cfg)
		o := options{name: "Home", device: "mac", port: 443, allPorts: true, yes: true}
		var out bytes.Buffer
		err := chooseRouting(t.Context(), c, &o, bufio.NewReader(strings.NewReader("y\n")), &out)
		if !errors.Is(err, errNeedsFullTunnel) || o.fullTunnel || readCelareTestFile(t, path) != cfg {
			t.Fatal("ignored unsupported DNS without consent", err, cfg)
		}
		o.fullTunnel = true
		if state, err := c.check(t.Context(), o); err != nil || !state.fullTunnel {
			t.Fatal("explicit full tunnel should retain separate DNS", err)
		}
	}
}
