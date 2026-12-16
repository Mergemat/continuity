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
	"github.com/Mergemat/continuity/internal/relay"
	"golang.org/x/sys/unix"
)

var (
	errCelareConfig    = errors.New("check config.toml with celare config check and fix the reported problems before setup")
	errConfigFile      = errors.New("check ownership and permissions for the Celare directory (0700) and config.toml (0600). Use a regular file without symlinks")
	errProfileTaken    = errors.New("a different Celare profile already uses this name. Review celare nodes list and choose another --name")
	errNeedsFullTunnel = errors.New("your Celare routing settings cannot be used for this profile. Run setup interactively or choose --full-tunnel to ignore global rules, including blocks, only for this profile")
	errUpdateCelare    = errors.New("full-tunnel profiles require Celare 0.3.1 or later. When a brief VPN interruption is safe, run brew upgrade --cask mergemat/tap/celare")
	celareVersion      = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
)

const (
	orderedUDP  = "stream=1&udp=1"
	allPortsUDP = "ports=1&stream=1&udp=1"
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
		return errServiceOutdated
	}
	return nil
}

func supportsCelare(version string, minPatch uint64) bool {
	m := celareVersion.FindStringSubmatch(version)
	if m == nil {
		return false
	}
	minor, err := strconv.ParseUint(m[2], 10, 64)
	if err != nil {
		return false
	}
	patch, err := strconv.ParseUint(m[3], 10, 64)
	return err == nil && (m[1] != "0" || minor > 3 || minor == 3 && (patch > minPatch || patch == minPatch && m[4] == ""))
}

type celareConfig struct {
	Default string
	DNS     []string
	Nodes   []struct {
		Name, Link string
		FullTunnel bool `toml:"full_tunnel"`
	} `toml:"node"`
	Rules []struct{} `toml:"rule"`
}

// This permission belongs to a local Celare entry. It never comes from the link.
func (cfg *celareConfig) fullTunnel(name string) bool {
	for _, n := range cfg.Nodes {
		if n.Name == name {
			return n.FullTunnel
		}
	}
	return false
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
	if _, err := toml.NewDecoder(bytes.NewReader(b)).Decode(&cfg); err != nil {
		return nil, errCelareConfig
	}
	return &cfg, nil
}

func (cfg *celareConfig) needsFullTunnel() bool {
	return len(cfg.Rules) != 0 || cfg.Default != "" && cfg.Default != "proxy" ||
		len(cfg.DNS) > 0 && (len(cfg.DNS) != 1 || !celareDNS(cfg.DNS[0]))
}

func celareDNS(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Path != "/dns-query" ||
		u.RawQuery != "" || u.Fragment != "" || u.Port() != "" && u.Port() != "443" {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return err == nil && relay.ValidResolverIP(ip)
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

type profileState struct {
	hasConfig  bool
	previous   netip.AddrPort
	fullTunnel bool
}

// Preflight is read-only. Recheck before saving because setup can spend
// several minutes waiting for SSH and the gateway.
func (c celareCLI) check(ctx context.Context, o options) (profileState, error) {
	var state profileState
	if !localDeviceName.MatchString(o.device) || strings.TrimSpace(o.name) == "" || strings.Contains(o.name, "/") ||
		strings.IndexFunc(o.name, unicode.IsControl) >= 0 || !utf8.ValidString(o.name) {
		return state, errors.New("choose a valid Celare device and a non-empty profile name without slashes or control characters")
	}
	var v struct{ Version string }
	upgrade := errors.New("install or update Celare to version 0.3.0 or later and retry setup")
	if err := c.run(ctx, &v, upgrade, "version"); err != nil {
		return state, err
	}
	if !supportsCelare(v.Version, 0) {
		return state, upgrade
	}
	cfg, err := readCelare(c.dir)
	if err != nil {
		return state, err
	}
	state.fullTunnel = o.fullTunnel
	if cfg != nil {
		state.hasConfig = true
		if err := c.run(ctx, nil, errCelareConfig, "config", "check"); err != nil {
			return state, err
		}
		state.previous, err = cfg.profile(o.name, o.device, profileQuery(o.allPorts))
		if err != nil {
			return state, err
		}
		if state.previous.IsValid() {
			state.fullTunnel = cfg.fullTunnel(o.name)
			if o.fullTunnel && !state.fullTunnel {
				return state, errors.New("this profile already uses shared routing. Setup will not change its routing mode")
			}
		}
	}
	// Celare writes to this fixed name when editing nodes.
	if _, err := os.Lstat(filepath.Join(c.dir, "config.toml.tmp")); !errors.Is(err, os.ErrNotExist) {
		return state, errors.New("review the existing Celare config.toml.tmp before changing profiles")
	}
	incompatible := cfg != nil && cfg.needsFullTunnel()
	if (state.fullTunnel || incompatible) && !supportsCelare(v.Version, 1) {
		return state, errUpdateCelare
	}
	if incompatible && !state.fullTunnel {
		if state.previous.IsValid() {
			return state, errors.New("this profile uses shared routing that is incompatible with Continuity. Setup will not change an existing profile or your global rules")
		}
		return state, errNeedsFullTunnel
	}
	return state, nil
}

func profileQuery(allPorts bool) string {
	if allPorts {
		return allPortsUDP
	}
	return orderedUDP
}

// Add only a new manual entry. A matching retry leaves the original file
// untouched, including every other node, subscription, DNS setting and rule.
func (c celareCLI) addProfile(ctx context.Context, o options, ip string) error {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Is4In6() || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() || o.port < 1 || o.port > 65535 {
		return errors.New("a Celare gateway needs a literal unicast IP and port from 1 to 65535")
	}
	want := netip.AddrPortFrom(addr, uint16(o.port))
	state, err := c.check(ctx, o)
	if err != nil {
		return err
	}
	if state.previous.IsValid() {
		if state.previous != want {
			return errProfileTaken
		}
		return nil
	}
	if !state.hasConfig {
		if err := c.run(ctx, nil, errors.New("could not create Celare's configuration. Check celare config path and retry setup"), "config", "init", "--continuity"); err != nil {
			return err
		}
	}
	query := profileQuery(o.allPorts)
	link := url.URL{Scheme: "continuity", User: url.User(o.device), Host: want.String(), RawQuery: query, Fragment: o.name}
	args := []string{"nodes", "add", "--name", o.name}
	if state.fullTunnel {
		args = append(args, "--full-tunnel")
	}
	failed := errors.New("could not add the Celare profile. Review celare nodes list and retry setup")
	if err := c.run(ctx, nil, failed, append(args, link.String())...); err != nil {
		return err
	}
	cfg, err := readCelare(c.dir)
	if err != nil || cfg == nil || cfg.fullTunnel(o.name) != state.fullTunnel {
		return failed
	}
	if got, err := cfg.profile(o.name, o.device, query); err != nil || got != want {
		return failed
	}
	if !state.fullTunnel && cfg.needsFullTunnel() {
		return errNeedsFullTunnel
	}
	return nil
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
	if cfg.needsFullTunnel() && !cfg.fullTunnel(name) {
		return errNeedsFullTunnel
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
