package setup

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const celareDefaults = `default = "proxy"
dns = ["https://1.1.1.1/dns-query"]
`
const celareStarter = celareDefaults + `
[[rule]]
name = "local"
action = "direct"
ips = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"]
`
const celareProfile = `
[[node]]
name = "Home"
link = "continuity://mac@192.0.2.1:443?udp=1&stream=1#Home"
`

// The fake accepts only the commands used for setup. In particular it refuses
// to initialize an existing file or to change the active tunnel.
const fakeCelareCLI = `#!/bin/sh
set -eu
umask 077
test "$CELARE_CONFIG_DIR" = "$TEST_DIR"
test "$1" = "--json"
shift
printf '%s\n' "$*" >> "$TEST_LOG"
echo "SECRET" >&2
cfg="$CELARE_CONFIG_DIR/config.toml"
if [ "$1 ${2-}" = "$TEST_FAIL" ]; then
  printf '{"ok":false,"error":"SECRET"}\n'
  exit 1
fi
case "$1" in
  version) printf '%s\n' "$TEST_VERSION"; exit 0;;
  status) printf '%s\n' "$TEST_STATUS"; exit 0;;
  config)
    case "$2" in
      check) test -f "$cfg";;
      init) test ! -e "$cfg"; mkdir -p "$CELARE_CONFIG_DIR"
        if [ "$#" = 2 ]; then printf '%s' "$TEST_STARTER" > "$cfg"
        else test "$3" = "--continuity"; printf '%s' "$TEST_DEFAULTS" > "$cfg"; fi;;
      *) exit 1;;
    esac;;
  nodes)
    case "$2" in
      add) test "$3" = "--name"; test -f "$cfg"
        case "$#" in
          5) link="$5";;
          6) test "$5" = "--full-tunnel"; link="$6";;
          *) exit 1;;
        esac
        printf "\n[[node]]\nname = '%s'\nlink = '%s'\n" "$4" "$link" >> "$cfg"
        if [ "$#" = 6 ]; then echo 'full_tunnel = true' >> "$cfg"; fi;;
      test) test "$#" -eq 6; test "$3 $4 $5" = "--timeout 15s --"; test "$6" = "$TEST_NAME"
        printf '%s\n' "$TEST_RESULT"; exit 0;;
      *) exit 1;;
    esac;;
  *) exit 1;;
esac
printf '{"ok":true,"data":{}}\n'
`

func newCelareTest(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "config with spaces")
	bin := filepath.Join(root, "fake celare")
	log := filepath.Join(root, "actions")
	t.Setenv("CELARE_CONFIG_DIR", filepath.Join(root, "wrong"))
	t.Setenv("TEST_VERSION", `{"ok":true,"data":{"version":"0.3.1"}}`)
	t.Setenv("TEST_NAME", "Home")
	t.Setenv("TEST_RESULT", `{"ok":true,"data":{"results":[{"node":"Home","ok":true}]}}`)
	t.Setenv("TEST_STARTER", celareStarter)
	t.Setenv("TEST_STATUS", `{"ok":true,"data":{"version":"0.4.0","state":"down"}}`)
	t.Setenv("TEST_DEFAULTS", celareDefaults)
	t.Setenv("TEST_LOG", log)
	t.Setenv("TEST_DIR", dir)
	t.Setenv("TEST_FAIL", "")
	if err := os.WriteFile(bin, []byte(fakeCelareCLI), 0700); err != nil {
		t.Fatal(err)
	}
	return bin, dir
}

func putCelareConfig(t *testing.T, dir, content string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(file, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return file
}

func readCelareTestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestCelareSetup(t *testing.T) {
	bin, dir := newCelareTest(t)
	const name = "Home #1 東京"
	if _, err := (celareCLI{bin, dir}).check(t.Context(), options{name: name, device: "my-mac"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("preflight changed config dir: %v", err)
	}
	if log := readCelareTestFile(t, os.Getenv("TEST_LOG")); log != "version\n" {
		t.Fatal(log)
	}
	for _, ip := range []string{"2001:db8::1", "2001:db8:0:0:0:0:0:1"} {
		if err := (celareCLI{bin, dir}).addProfile(t.Context(), options{name: name, device: "my-mac", port: 443}, ip); err != nil {
			t.Fatal(err)
		}
	}
	got := readCelareTestFile(t, filepath.Join(dir, "config.toml"))
	const link = "continuity://my-mac@[2001:db8::1]:443?stream=1&udp=1#Home%20%231%20%E6%9D%B1%E4%BA%AC"
	if !strings.HasPrefix(got, celareDefaults) || !strings.Contains(got, link) || strings.Count(got, "[[node]]") != 1 {
		t.Fatal(got)
	}
	log := readCelareTestFile(t, os.Getenv("TEST_LOG"))
	if strings.Count(log, "config init --continuity") != 1 || strings.Count(log, "nodes add") != 1 {
		t.Fatal(log)
	}
}

func TestCelareExisting(t *testing.T) {
	bin, dir := newCelareTest(t)
	const config = "# preserve this\n" + celareProfile
	file := putCelareConfig(t, dir, config)
	if err := (celareCLI{bin, dir}).addProfile(t.Context(), options{name: "Home", device: "mac", port: 443}, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, device, ip string
		port             int
	}{
		{"Home", "mac", "192.0.2.2", 443}, {"Home", "mac", "192.0.2.1", 80},
		{"Home", "new", "192.0.2.1", 443}, {"Other", "MAC", "192.0.2.1", 443},
		{"New", "dev", "localhost", 443}, {"New", "dev", "127.0.0.1", 65536},
		{"New", "dev", "fe80::1%en0", 443}, {"New", "dev", "0.0.0.0", 443},
		{"New", "../mac", "192.0.2.1", 443}, {"sub/name", "dev", "192.0.2.1", 443},
	} {
		if err := (celareCLI{bin, dir}).addProfile(t.Context(), options{name: tc.name, device: tc.device, port: tc.port}, tc.ip); err == nil {
			t.Fatalf("accepted %+v", tc)
		}
	}
	if got := readCelareTestFile(t, file); got != config {
		t.Fatal(got)
	}
	if err := (celareCLI{bin, dir}).addProfile(t.Context(), options{name: "New", device: "new", port: 443}, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	got := readCelareTestFile(t, file)
	if !strings.HasPrefix(got, config) || !strings.Contains(got, "continuity://new@192.0.2.1:443?stream=1&udp=1#New") {
		t.Fatal(got)
	}
}

func TestSavedProfileRetryHint(t *testing.T) {
	bin, dir := newCelareTest(t)
	original := options{target: "box", name: "Home", port: 8443}
	if err := original.destination(); err != nil {
		t.Fatal(err)
	}
	c := celareCLI{bin, dir}
	if err := c.addProfile(t.Context(), original, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.toml")
	before := readCelareTestFile(t, path)
	for _, args := range [][]string{{"--port", "9443"}, {"--all-ports"}, {"--ssh-port", "2200"}} {
		o, err := parseOptions(append([]string{"box", "--name", "Home"}, args...))
		if err != nil || o.destination() != nil {
			t.Fatal("invalid test options")
		}
		_, err = c.check(t.Context(), o)
		if !errors.Is(err, errProfileTaken) || !strings.Contains(err.Error(), "original SSH destination, ports and --all-ports") {
			t.Fatalf("missing retry guidance for %v: %v", args, err)
		}
	}
	if readCelareTestFile(t, path) != before {
		t.Fatal("changed saved profile during retry")
	}
}

func TestCelareConfigPreflight(t *testing.T) {
	bin, dir := newCelareTest(t)
	for _, config := range []string{"", celareDefaults, `dns = ["https://[2606:4700:4700::1111]:443/dns-query"]`, celareProfile} {
		putCelareConfig(t, dir, config)
		if _, err := (celareCLI{bin, dir}).check(t.Context(), options{name: "Home", device: "mac"}); err != nil {
			t.Fatal(err)
		}
	}
	putCelareConfig(t, dir, celareStarter)
	if _, err := (celareCLI{bin, dir}).check(t.Context(), options{name: "Home", device: "mac"}); !errors.Is(err, errNeedsFullTunnel) {
		t.Fatalf("stock rule: %v", err)
	}
	for _, config := range []string{
		`default = "direct"`, `dns = ["https://example.org/dns-query"]`, `dns = ["https://10.0.0.1/dns-query"]`,
		`dns = ["https://1.1.1.1:8443/dns-query"]`, `dns = ["https://SECRET@1.1.1.1/dns-query"]`,
		`dns = ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"]`, `not toml SECRET`,
		celareStarter + "port = \"80\"\n", celareStarter + "domains = []\n", celareStarter + "[[rule]]\naction = \"block\"\n",
		strings.ReplaceAll(celareStarter, "1.1.1.1", "8.8.8.8"), strings.ReplaceAll(celareStarter, "10.0.0.0/8", "10.0.0.0/9"),
		celareStarter + strings.ReplaceAll(celareProfile, "mac@", "taken@"),
		strings.ReplaceAll(celareProfile, "stream=1", "retry=1"), strings.ReplaceAll(celareProfile, "mac@", "mac:SECRET@"),
		strings.ReplaceAll(celareProfile, "continuity://", "vless://"),
	} {
		file := putCelareConfig(t, dir, config)
		_, err := (celareCLI{bin, dir}).check(t.Context(), options{name: "Home", device: "mac"})
		if err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%q: %v", config, err)
		}
		if readCelareTestFile(t, file) != config {
			t.Fatal("configuration changed")
		}
	}
	putCelareConfig(t, dir, celareStarter)
	t.Setenv("TEST_FAIL", "config check")
	if _, err := (celareCLI{bin, dir}).check(t.Context(), options{name: "Home", device: "mac"}); !errors.Is(err, errCelareConfig) {
		t.Fatal(err)
	}
}

func TestCelareRejectUnsafeFiles(t *testing.T) {
	for _, kind := range []string{"symlink", "directory", "fifo", "symlink-dir", "temporary", "writable", "writable-dir"} {
		t.Run(kind, func(t *testing.T) {
			bin, dir := newCelareTest(t)
			other := putCelareConfig(t, t.TempDir(), celareDefaults)
			path := filepath.Join(dir, "config.toml")
			if kind != "symlink-dir" {
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			var err error
			switch kind {
			case "symlink":
				err = os.Symlink(other, path)
			case "directory":
				err = os.Mkdir(path, 0700)
			case "fifo":
				err = unix.Mkfifo(path, 0600)
			case "symlink-dir":
				err = os.Symlink(filepath.Dir(other), dir)
			case "temporary":
				err = os.Symlink(other, path+".tmp")
			case "writable":
				err = os.Chmod(putCelareConfig(t, dir, celareDefaults), 0666)
			case "writable-dir":
				err = os.Chmod(dir, 0777)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := (celareCLI{bin, dir}).check(t.Context(), options{name: "Home", device: "mac"}); err == nil {
				t.Fatal("accepted unsafe file")
			}
			if log := readCelareTestFile(t, os.Getenv("TEST_LOG")); log != "version\n" {
				t.Fatal(log)
			}
		})
	}
}

func TestCelareRetryAfterInterruptedAdd(t *testing.T) {
	bin, dir := newCelareTest(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (celareCLI{bin, dir}).check(ctx, options{name: "Home", device: "mac"}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	t.Setenv("TEST_FAIL", "nodes add")
	err := (celareCLI{bin, dir}).addProfile(t.Context(), options{name: "Home", device: "mac", port: 443}, "192.0.2.1")
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatal(err)
	}
	if got := readCelareTestFile(t, filepath.Join(dir, "config.toml")); got != celareDefaults {
		t.Fatal(got)
	}
	t.Setenv("TEST_FAIL", "")
	if err := (celareCLI{bin, dir}).addProfile(t.Context(), options{name: "Home", device: "mac", port: 443}, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if log := readCelareTestFile(t, os.Getenv("TEST_LOG")); strings.Count(log, "config init") != 1 {
		t.Fatal(log)
	}
}

func TestCelareVersion(t *testing.T) {
	for want, versions := range map[celareRouting][]string{
		celareBasic:       {"0.3.0", "v0.3.0+build"},
		celareFullTunnel:  {"0.3.1", "0.3.2", "0.3.99"},
		celareSharedRules: {"0.4.0", "v0.4.0+build.2", "0.4.1", "0.13.0", "1.0.0"},
		celareUnsupported: {"dev", "", "0.2.99", "0.3.0-rc.1", "0.3", "bad.4.0", "0.3.00", "0.4.0-rc.1", "0.4.9-dirty", "0.4.0+.", "0.4", "0.4.0 suffix", "18446744073709551616.0.0"},
	} {
		for _, v := range versions {
			if got := routingSupport(v); got != want {
				t.Errorf("routing support for %q = %d, want %d", v, got, want)
			}
		}
	}
	bin, dir := newCelareTest(t)
	for _, output := range []string{`{"ok":true,"data":{"version":"0.2.1"}}`, "SECRET", `{"ok":false,"error":"SECRET"}`} {
		t.Setenv("TEST_VERSION", output)
		if _, err := (celareCLI{bin, dir}).check(t.Context(), options{name: "Home", device: "mac"}); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Fatal(err)
		}
	}
	t.Setenv("TEST_VERSION", `{"ok":true,"data":{"version":"0.3.0"},"next":["celare service install"]}`)
	if _, err := (celareCLI{bin, dir}).check(t.Context(), options{name: "Home", device: "mac"}); err == nil || !strings.Contains(err.Error(), "celare service install") {
		t.Fatal(err)
	}
}

func TestCelareProbe(t *testing.T) {
	bin, dir := newCelareTest(t)
	putCelareConfig(t, dir, celareProfile)
	if err := ProbeProfile(t.Context(), bin, dir, "Home"); err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{
		`{"ok":true,"data":{"results":[{"node":"Home","ok":false,"error":"SECRET"}]}}`,
		`{"ok":true,"data":{"results":[{"node":"Other","ok":true}]}}`,
		`{"ok":true,"data":{"results":[]}}`, `{"ok":false,"error":"SECRET"}`, "SECRET",
	} {
		t.Setenv("TEST_RESULT", output)
		if err := ProbeProfile(t.Context(), bin, dir, "Home"); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Fatal(err)
		}
	}
}

func TestFullTunnelConsent(t *testing.T) {
	for _, tc := range []struct {
		name, input         string
		yes, explicit, want bool
	}{
		{"empty", "\n", false, false, false},
		{"declined", "n\n", false, false, false},
		{"unattended", "y\n", true, false, false},
		{"interactive", "y\n", false, false, true},
		{"requested", "", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin, dir := newCelareTest(t)
			c := celareCLI{bin, dir}
			rules := celareStarter + "\n[[rule]]\naction = 'block'\ndomains = ['example.org']\n"
			file := putCelareConfig(t, dir, rules)
			o := options{name: "Home", device: "mac", port: 443, fullTunnel: tc.explicit, yes: tc.yes}
			var out bytes.Buffer
			err := chooseRouting(t.Context(), c, &o, bufio.NewReader(strings.NewReader(tc.input)), &out)
			if (err == nil) != tc.want || o.fullTunnel != tc.want || readCelareTestFile(t, file) != rules {
				t.Fatalf("routing choice %v, error %v", o.fullTunnel, err)
			}
			if !tc.yes && (!strings.Contains(out.String(), "blocks and direct") || !strings.Contains(out.String(), "1.1.1.1")) {
				t.Fatal("prompt omitted routing or DNS impact")
			}
			if !tc.want {
				if err := c.addProfile(t.Context(), o, "192.0.2.1"); !errors.Is(err, errNeedsFullTunnel) || readCelareTestFile(t, file) != rules {
					t.Fatal("unapproved profile accepted")
				}
				return
			}
			if err := c.addProfile(t.Context(), o, "192.0.2.1"); err != nil {
				t.Fatal(err)
			}
			saved := readCelareTestFile(t, file)
			if !strings.HasPrefix(saved, rules) || strings.Count(saved, "full_tunnel = true") != 1 || strings.Contains(saved, "?full") {
				t.Fatal("profile changed global rules or exported local settings")
			}
			if err := c.addProfile(t.Context(), o, "192.0.2.1"); err != nil || readCelareTestFile(t, file) != saved {
				t.Fatal("retry changed routing", err)
			}
			o.fullTunnel = false
			if err := c.addProfile(t.Context(), o, "192.0.2.1"); !errors.Is(err, errRoutingMismatch) || readCelareTestFile(t, file) != saved {
				t.Fatal("retry skipped rules without explicit consent", err)
			}
			if err := ProbeProfile(t.Context(), bin, dir, "Home"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFullTunnelCompatibility(t *testing.T) {
	bin, dir := newCelareTest(t)
	c := celareCLI{bin, dir}
	o := options{name: "Home", device: "mac", port: 443, fullTunnel: true}
	file := putCelareConfig(t, dir, celareStarter)
	for _, v := range []string{"0.3.0", "0.3.1-rc.1"} {
		t.Setenv("TEST_VERSION", `{"ok":true,"data":{"version":"`+v+`"}}`)
		if err := c.addProfile(t.Context(), o, "192.0.2.1"); !errors.Is(err, errUpdateCelare) || readCelareTestFile(t, file) != celareStarter {
			t.Fatal("incompatible CLI", v, err)
		}
	}
	t.Setenv("TEST_VERSION", `{"ok":true,"data":{"version":"0.3.1"}}`)
	putCelareConfig(t, dir, celareProfile)
	if err := c.addProfile(t.Context(), o, "192.0.2.1"); err == nil || readCelareTestFile(t, file) != celareProfile {
		t.Fatal("changed an existing profile's routing")
	}
	putCelareConfig(t, dir, celareStarter+celareProfile)
	if err := ProbeProfile(t.Context(), bin, dir, "Home"); !errors.Is(err, errNeedsFullTunnel) {
		t.Fatal("unmarked profile must obey global routing")
	}
}

func TestCelareProbeRouteErrors(t *testing.T) {
	bin, dir := newCelareTest(t)
	putCelareConfig(t, dir, celareProfile)
	for _, tc := range []struct {
		row  string
		want error
	}{
		{`{"node":"Home","ok":false,"reason":"no_ipv4_route","error":"SECRET"}`, errNoIPv4Route},
		{`{"node":"Home","ok":false,"reason":"no_ipv6_route","error":"SECRET"}`, errNoIPv6Route},
		{`{"node":"Home","ok":false,"reason":"no_default_route","error":"SECRET"}`, errNoRoute},
		{`{"node":"Other","ok":false,"reason":"no_ipv4_route"}`, nil},
		{`{"node":"Home","reason":"no_ipv4_route"}`, nil},
		{`{"node":"Home","ok":true,"reason":"no_ipv6_route"}`, nil},
		{`{"node":"Home","ok":false,"reason":"SECRET","error":"no_default_route"}`, nil},
		{`{"node":"Home","ok":false,"error":"no_ipv4_route"}`, nil},
	} {
		t.Setenv("TEST_RESULT", `{"ok":true,"data":{"results":[`+tc.row+`]}}`)
		err := ProbeProfile(t.Context(), bin, dir, "Home")
		if err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Fatalf("unsafe result: %v", err)
		}
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("wanted %v got %v", tc.want, err)
		}
		if tc.want == nil && (errors.Is(err, errNoIPv4Route) || errors.Is(err, errNoIPv6Route) || errors.Is(err, errNoRoute)) {
			t.Error("incorrect route diagnosis")
		}
	}
}

func TestSessionPairingQuery(t *testing.T) {
	for _, tc := range []struct {
		version string
		ok      bool
	}{{"0.4.7", false}, {"0.4.8", true}, {"v0.4.9", true}, {"0.5.0", true}, {"1.0.0", true}, {"0.4.8-dev", false}} {
		if sessionSupport(tc.version) != tc.ok {
			t.Fatal(tc.version)
		}
	}
	opts, err := parseOptions([]string{"root@example.test", "--session", "--all-ports"})
	if err != nil || !opts.session {
		t.Fatal(err)
	}
	if got := opts.profileQuery(); got != "ports=1&session=1&stream=1&udp=1" {
		t.Fatal(got)
	}
	opts.session = false
	if got := opts.profileQuery(); got != allPortsUDP {
		t.Fatal(got)
	}
}
