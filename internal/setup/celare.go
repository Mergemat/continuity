package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/BurntSushi/toml"
	"golang.org/x/sys/unix"
)

// ErrStarterRule identifies only Celare's original local-network exception.
// The caller can offer an explicit choice. Setup never edits routing rules here.
var ErrStarterRule = errors.New("the Celare starter rule sends local network traffic directly on every profile. Continuity requires no split rules. Review celare rules list")

var (
	errCelareConfig = errors.New("check config.toml with celare config check and fix the reported problems before setup")
	errConfigFile   = errors.New("check ownership and permissions for the Celare directory (0700) and config.toml (0600). Use a regular file without symlinks")
	errProfileTaken = errors.New("a different Celare profile already uses this name. Review celare nodes list and choose another --name")
	errSplitRules   = errors.New("Continuity requires no split rules. Review celare rules list and keep a backup of config.toml before changing routing for all profiles")
	celareVersion   = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
)

const (
	celareDefaultDNS = "https://1.1.1.1/dns-query"
	orderedUDP       = "stream=1&udp=1"
	allPortsUDP      = "ports=1&stream=1&udp=1"
)

type celareCLI struct{ binary, dir string }

// Command output can contain credentials, subscription errors or share links.
// Return only known diagnostics and never relay the underlying process error.
func (c celareCLI) run(ctx context.Context, dst any, failure error, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.binary, append([]string{"--json"}, args...)...)
	cmd.Env = append(cmd.Environ(), "CELARE_CONFIG_DIR="+c.dir)
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var result struct {
		OK   bool
		Data json.RawMessage
		Next []string
	}
	if err != nil || json.Unmarshal(out, &result) != nil || !result.OK || len(result.Data) == 0 ||
		string(result.Data) == "null" || dst != nil && json.Unmarshal(result.Data, dst) != nil {
		return failure
	}
	if slices.Contains(result.Next, "celare service install") {
		return errors.New("Celare's background service and CLI versions differ. Run celare service install, then retry setup")
	}
	return nil
}

func supportedCelare(version string) bool {
	m := celareVersion.FindStringSubmatch(version)
	if m == nil {
		return false
	}
	minor, err := strconv.ParseUint(m[2], 10, 64)
	return err == nil && (m[1] != "0" || minor > 3 || minor == 3 && (m[3] != "0" || m[4] == ""))
}

type celareConfig struct {
	Default string
	DNS     []string
	Nodes   []struct{ Name, Link string } `toml:"node"`
	Rules   []struct {
		Name, Action string
		IPs          []string
	} `toml:"rule"`
}

// Read only the fields needed to check compatibility. Celare validates the
// entire configuration, including share links, with its own config check.
func readSettingsFile(dir string) ([]byte, error) {
	if dir == "" {
		return nil, errConfigFile
	}
	fd, err := unix.Open(filepath.Clean(dir), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, errConfigFile
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || int(st.Uid) != os.Geteuid() || st.Mode&0022 != 0 {
		return nil, errConfigFile
	}
	err = unix.Fstatat(fd, "config.toml", &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errConfigFile
	}
	n, err := unix.Openat(fd, "config.toml", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, errConfigFile
	}
	f := os.NewFile(uintptr(n), "config.toml")
	defer f.Close()
	if unix.Fstat(n, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || int(st.Uid) != os.Geteuid() || st.Mode&0022 != 0 {
		return nil, errConfigFile
	}
	const maxConfig = 8 << 20
	b, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil || len(b) > maxConfig {
		return nil, errCelareConfig
	}
	return b, nil
}

func readCelare(dir string) (*celareConfig, error) {
	b, err := readSettingsFile(dir)
	if err != nil || b == nil {
		return nil, err
	}
	var cfg celareConfig
	md, err := toml.NewDecoder(bytes.NewReader(b)).Decode(&cfg)
	if err != nil {
		return nil, errCelareConfig
	}
	// Any additional rule field disqualifies the one recognized starter rule.
	for _, key := range md.Undecoded() {
		if strings.EqualFold(key[0], "rule") {
			return nil, errSplitRules
		}
	}
	return &cfg, nil
}

func (cfg *celareConfig) routing() error {
	if cfg.Default != "" && cfg.Default != "proxy" {
		return errors.New("Continuity requires default = \"proxy\" in Celare's config.toml. Review the impact on your other profiles before changing it")
	}
	if len(cfg.DNS) > 0 && (len(cfg.DNS) != 1 || !celareDNS(cfg.DNS[0])) {
		return errors.New("Continuity requires one public IP-based DNS-over-HTTPS resolver in config.toml, for example dns = [\"https://1.1.1.1/dns-query\"]")
	}
	if len(cfg.Rules) == 0 {
		return nil
	}
	r := cfg.Rules[0]
	if len(cfg.Rules) == 1 && cfg.Default == "proxy" && slices.Equal(cfg.DNS, []string{celareDefaultDNS}) &&
		r.Name == "local" && r.Action == "direct" && slices.Equal(r.IPs, []string{
		"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
		"169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10",
	}) {
		return ErrStarterRule
	}
	return errSplitRules
}

func celareDNS(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Path != "/dns-query" ||
		u.RawQuery != "" || u.Fragment != "" || u.Port() != "" && u.Port() != "443" {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return err == nil && ip.Zone() == "" && !ip.Is4In6() && ip.IsGlobalUnicast() && !ip.IsPrivate()
}

func (cfg *celareConfig) profile(name, device, query string) (netip.AddrPort, error) {
	var endpoint netip.AddrPort
	for _, n := range cfg.Nodes {
		u, err := url.Parse(n.Link)
		isProfile := err == nil && u.Scheme == "continuity" && u.User != nil
		if n.Name != name {
			// Device directories can be case-insensitive on macOS.
			if isProfile && device != "" && strings.EqualFold(u.User.Username(), device) {
				return netip.AddrPort{}, errors.New("another Celare profile uses this device. Review celare nodes list and retry with the original --name")
			}
			continue
		}
		if endpoint.IsValid() || !isProfile || device != "" && u.User.Username() != device || u.Path != "" {
			return netip.AddrPort{}, errProfileTaken
		}
		q, err := url.ParseQuery(u.RawQuery)
		if _, password := u.User.Password(); password || err != nil || (q.Encode() != orderedUDP && q.Encode() != allPortsUDP) || query != "" && q.Encode() != query {
			return netip.AddrPort{}, errProfileTaken
		}
		endpoint, err = netip.ParseAddrPort(u.Host)
		if err != nil || endpoint.Port() == 0 {
			return netip.AddrPort{}, errProfileTaken
		}
	}
	return endpoint, nil
}

func (c celareCLI) check(ctx context.Context, name, device, query string) (bool, netip.AddrPort, error) {
	var zero netip.AddrPort
	if !localDeviceName.MatchString(device) || strings.TrimSpace(name) == "" || strings.Contains(name, "/") ||
		strings.IndexFunc(name, unicode.IsControl) >= 0 || !utf8.ValidString(name) {
		return false, zero, errors.New("choose a valid Celare device and a non-empty profile name without slashes or control characters")
	}
	var v struct{ Version string }
	upgrade := errors.New("install or update Celare to version 0.3.0 or later and retry setup")
	if err := c.run(ctx, &v, upgrade, "version"); err != nil {
		return false, zero, err
	}
	if !supportedCelare(v.Version) {
		return false, zero, upgrade
	}
	cfg, err := readCelare(c.dir)
	if err != nil {
		return false, zero, err
	}
	var endpoint netip.AddrPort
	if cfg != nil {
		if err := c.run(ctx, nil, errCelareConfig, "config", "check"); err != nil {
			return false, zero, err
		}
		endpoint, err = cfg.profile(name, device, query)
		if err != nil {
			return false, zero, err
		}
	}
	// Celare 0.3.0 writes to this fixed name when editing nodes or rules.
	if _, err := os.Lstat(filepath.Join(c.dir, "config.toml.tmp")); !errors.Is(err, os.ErrNotExist) {
		return false, zero, errors.New("review the existing Celare config.toml.tmp before changing profiles or rules")
	}
	if cfg == nil {
		return false, zero, nil
	}
	return true, endpoint, cfg.routing()
}

func profileQuery(allPorts bool) string {
	if allPorts {
		return allPortsUDP
	}
	return orderedUDP
}

// CheckCelare is read-only and can run before contacting the VPS.
func CheckCelare(ctx context.Context, binary, configDir, name, device string, allPorts bool) error {
	_, _, err := (celareCLI{binary, configDir}).check(ctx, name, device, profileQuery(allPorts))
	return err
}

// AddProfile creates a new configuration only on first use. A repeat with the
// same device, endpoint and delivery mode leaves the existing file untouched.
func AddProfile(ctx context.Context, binary, configDir, name, device, ip string, port int, allPorts bool) error {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Is4In6() || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() || port < 1 || port > 65535 {
		return errors.New("a Celare gateway needs a literal unicast IP and port from 1 to 65535")
	}
	want := netip.AddrPortFrom(addr, uint16(port))
	c := celareCLI{binary, configDir}
	query := profileQuery(allPorts)
	exists, previous, err := c.check(ctx, name, device, query)
	if err != nil {
		return err
	}
	if previous.IsValid() {
		if previous != want {
			return errProfileTaken
		}
		return nil
	}
	if !exists {
		if err := c.run(ctx, nil, errors.New("could not create Celare's configuration. Check celare config path and retry setup"), "config", "init", "--continuity"); err != nil {
			return err
		}
	}
	link := url.URL{Scheme: "continuity", User: url.User(device), Host: want.String(), RawQuery: query, Fragment: name}
	failed := errors.New("could not add the Celare profile. Review celare nodes list and retry setup")
	if err := c.run(ctx, nil, failed, "nodes", "add", "--name", name, link.String()); err != nil {
		return err
	}
	cfg, err := readCelare(configDir)
	if err != nil || cfg == nil {
		return failed
	}
	if got, err := cfg.profile(name, device, query); err != nil || got != want {
		return failed
	}
	return cfg.routing()
}

// ProbeProfile uses Celare's isolated engine. The process may succeed even
// when a node failed, so require a positive result for exactly this profile.
func ProbeProfile(ctx context.Context, binary, configDir, name string) error {
	cfg, err := readCelare(configDir)
	if err != nil {
		return err
	}
	if cfg == nil {
		return errCelareConfig
	}
	if err := cfg.routing(); err != nil {
		return err
	}
	if endpoint, err := cfg.profile(name, "", ""); err != nil || !endpoint.IsValid() {
		return errors.New("could not find the configured Continuity profile. Review celare nodes list")
	}
	var data struct {
		Results []struct {
			Node string
			OK   bool
		}
	}
	failed := errors.New("Celare could not verify the new profile. Check the core installation and gateway connectivity, then retry celare nodes test for this profile")
	c := celareCLI{binary, configDir}
	if err := c.run(ctx, &data, failed, "nodes", "test", "--timeout", "15s", "--", name); err != nil {
		return err
	}
	if len(data.Results) != 1 || data.Results[0].Node != name || !data.Results[0].OK {
		return failed
	}
	return nil
}
