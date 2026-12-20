package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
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
	errProfileTaken    = errors.New("this Celare profile name is in use. For the same VPS, match the original SSH destination, ports and --all-ports setting, including --alternate and --session if used. Choose another --name only for a different VPS")
	errRoutingMismatch = errors.New("the existing Celare profile uses a different routing mode")
	errNeedsFullTunnel = errors.New("your Celare routing settings cannot be used for this profile. Run setup interactively or choose --full-tunnel to ignore global rules, including blocks, only for this profile")
	errUpdateCelare    = errors.New("setup requires Celare 0.3.0+, full-tunnel profiles need 0.3.1+ and shared rules need 0.4.0+. When a brief VPN interruption is safe, run brew upgrade --cask mergemat/tap/celare")
	errNoService       = errors.New("the Celare service is unreachable")
	errNoIPv4Route     = errors.New("this Mac has no IPv4 route to the gateway. Try a network with IPv4")
	errNoIPv6Route     = errors.New("this Mac has no IPv6 route to the gateway. Try a network with IPv6")
	errNoRoute         = errors.New("this Mac has no default route outside Celare. Reconnect to the network")
	celareVersion      = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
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
		OK    bool
		Data  json.RawMessage
		Next  []string
		Error struct{ Code string }
	}
	if json.Unmarshal(out, &result) != nil {
		return failure
	}
	if slices.Contains(result.Next, "celare service install") {
		return errServiceOutdated
	}
	if !result.OK && result.Error.Code == "daemon_unreachable" && len(args) == 1 && args[0] == "status" {
		return errNoService
	}
	if err != nil || !result.OK || len(result.Data) == 0 ||
		string(result.Data) == "null" || dst != nil && json.Unmarshal(result.Data, dst) != nil {
		return failure
	}
	return nil
}

// A version or development label we cannot recognize grants no capabilities.
type celareRouting uint8

const (
	celareUnsupported celareRouting = iota
	celareBasic
	celareFullTunnel
	celareSharedRules
)

func routingSupport(version string) celareRouting {
	m := celareVersion.FindStringSubmatch(version)
	if m == nil {
		return celareUnsupported
	}
	major, majorErr := strconv.ParseUint(m[1], 10, 64)
	minor, minorErr := strconv.ParseUint(m[2], 10, 64)
	patch, patchErr := strconv.ParseUint(m[3], 10, 64)
	switch {
	case majorErr != nil || minorErr != nil || patchErr != nil:
		return celareUnsupported
	case major > 0 || minor >= 4:
		return celareSharedRules
	case minor == 3 && patch >= 1:
		return celareFullTunnel
	case minor == 3:
		return celareBasic
	default:
		return celareUnsupported
	}
}

func sessionSupport(version string) bool {
	m := celareVersion.FindStringSubmatch(version)
	if m == nil || routingSupport(version) != celareSharedRules {
		return false
	}
	if m[1] != "0" || m[2] != "4" {
		return true
	}
	patch, _ := strconv.ParseUint(m[3], 10, 64)
	return patch >= 8
}

func (c celareCLI) routing(ctx context.Context, session bool) (celareRouting, error) {
	var cli, service struct{ Version string }
	if err := c.run(ctx, &cli, errUpdateCelare, "version"); err != nil {
		return celareUnsupported, err
	}
	if session && !sessionSupport(cli.Version) {
		return celareUnsupported, errors.New("single sessions require Celare 0.4.8 or newer")
	}
	support := routingSupport(cli.Version)
	if support == celareUnsupported {
		return support, errUpdateCelare
	}
	if support == celareSharedRules {
		// Fresh installations can save and probe a profile before installing
		// the daemon. A running daemon must positively identify its build.
		err := c.run(ctx, &service, errServiceOutdated, "status")
		if err != nil && !errors.Is(err, errNoService) {
			return celareUnsupported, err
		}
		if err == nil && service.Version != cli.Version {
			return celareUnsupported, errServiceOutdated
		}
	}
	return support, nil
}

type celareConfig struct {
	Default string
	DNS     []string
	Nodes   []struct {
		Name, Link string
		FullTunnel bool `toml:"full_tunnel"`
	} `toml:"node"`
	Rules []struct{ Action, DNS string } `toml:"rule"`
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

// An existing profile cannot grant permission to skip shared rules on a
// later setup. A retry must explicitly match the saved routing choice.
func matchRouting(saved, requested bool) error {
	if saved == requested {
		return nil
	}
	if saved {
		return fmt.Errorf("%w. It uses a full tunnel that skips shared rules, including blocks. Retry with --full-tunnel only if you accept this", errRoutingMismatch)
	}
	return fmt.Errorf("%w. It uses shared routing. Retry without --full-tunnel to keep your rules", errRoutingMismatch)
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

// Celare validates the individual rules. A direct rule's DNS server stays
// on the direct path. A proxied lookup must use DoH since the gateway never
// grants port 53, even with --all-ports.
func (cfg *celareConfig) checkRouting(support celareRouting, fullTunnel bool) error {
	if support == celareUnsupported || support < celareFullTunnel && fullTunnel {
		return errUpdateCelare
	}
	if cfg == nil || fullTunnel {
		return nil
	}
	incompatible := errNeedsFullTunnel
	if support < celareFullTunnel {
		incompatible = errUpdateCelare
	}
	if len(cfg.DNS) > 0 && (len(cfg.DNS) != 1 || !celareDNS(cfg.DNS[0])) {
		return incompatible
	}
	if support < celareSharedRules && (len(cfg.Rules) > 0 || cfg.Default != "" && cfg.Default != "proxy") {
		return incompatible
	}
	switch cfg.Default {
	case "", "proxy", "direct", "block":
	default:
		return errCelareConfig
	}
	for _, r := range cfg.Rules {
		if r.DNS != "" && r.Action != "direct" && !celareDNS(r.DNS) {
			return incompatible
		}
	}
	return nil
}

func celareDNS(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Path != "/dns-query" ||
		u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || strings.Contains(s, "#") ||
		strings.HasSuffix(u.Host, ":") || u.Port() != "" && u.Port() != "443" {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return err == nil && ip.Is6() == strings.HasPrefix(u.Host, "[") && relay.ValidResolverIP(ip)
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
		if _, password := u.User.Password(); password || err != nil || query != "" && q.Encode() != query {
			return netip.AddrPort{}, errProfileTaken
		}
		endpoint, err = netip.ParseAddrPort(u.Host)
		if err != nil || endpoint.Port() == 0 {
			return netip.AddrPort{}, errProfileTaken
		}
		// A standalone probe has no requested query to compare against.
		// Apply the same two-address and port constraints in that case.
		if q.Has("alt") {
			alt, err := netip.ParseAddrPort(q.Get("alt"))
			if err != nil || len(q["alt"]) != 1 || alt.Port() != endpoint.Port() || alt.String() != q.Get("alt") ||
				checkAlternate(endpoint.Addr().String(), alt.Addr().String()) != nil {
				return netip.AddrPort{}, errProfileTaken
			}
			q.Del("alt")
		}
		if q.Has("session") {
			if q.Get("session") != "1" || len(q["session"]) != 1 {
				return netip.AddrPort{}, errProfileTaken
			}
			q.Del("session")
		}
		if base := q.Encode(); base != orderedUDP && base != allPortsUDP {
			return netip.AddrPort{}, errProfileTaken
		}
	}
	return endpoint, nil
}

type profileState struct {
	support    celareRouting
	hasConfig  bool
	previous   netip.AddrPort
	fullTunnel bool
}

// Preflight is read-only. Recheck before saving because setup can spend
// several minutes waiting for SSH and the gateway.
func (c celareCLI) check(ctx context.Context, o options) (profileState, error) {
	var state profileState
	if err := checkAlternate(o.address, o.alternate); err != nil {
		return state, err
	}
	if !localDeviceName.MatchString(o.device) || strings.TrimSpace(o.name) == "" || strings.Contains(o.name, "/") ||
		strings.IndexFunc(o.name, unicode.IsControl) >= 0 || !utf8.ValidString(o.name) {
		return state, errors.New("choose a valid Celare device and a non-empty profile name without slashes or control characters")
	}
	support, err := c.routing(ctx, o.session)
	if err != nil {
		return state, err
	}
	state.support = support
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
		state.previous, err = cfg.profile(o.name, o.device, o.profileQuery())
		if err != nil {
			return state, err
		}
		if state.previous.IsValid() {
			if err := matchRouting(cfg.fullTunnel(o.name), o.fullTunnel); err != nil {
				return state, err
			}
		}
	}
	// Celare writes to this fixed name when editing nodes.
	if _, err := os.Lstat(filepath.Join(c.dir, "config.toml.tmp")); !errors.Is(err, os.ErrNotExist) {
		return state, errors.New("review the existing Celare config.toml.tmp before changing profiles")
	}
	if err := cfg.checkRouting(support, state.fullTunnel); err != nil {
		if errors.Is(err, errNeedsFullTunnel) && state.previous.IsValid() {
			return state, errors.New("this profile uses shared routing that is incompatible with Continuity. Setup will not change an existing profile or your global rules")
		}
		return state, err
	}
	return state, nil
}

func (o options) profileQuery() string {
	q := url.Values{"stream": {"1"}, "udp": {"1"}}
	if o.session {
		q.Set("session", "1")
	}
	if o.allPorts {
		q.Set("ports", "1")
	}
	if o.alternate != "" {
		q.Set("alt", net.JoinHostPort(o.alternate, strconv.Itoa(o.port)))
	}
	return q.Encode()
}

// Add only a new manual entry. A matching retry leaves the original file
// untouched, including every other node, subscription, DNS setting and rule.
func (c celareCLI) addProfile(ctx context.Context, o options, ip string) error {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Is4In6() || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() || o.port < 1 || o.port > 65535 {
		return errors.New("a Celare gateway needs a literal unicast IP and port from 1 to 65535")
	}
	want := netip.AddrPortFrom(addr, uint16(o.port))
	if o.alternate != "" && addr.String() != o.address {
		return errProfileTaken
	}
	state, err := c.check(ctx, o)
	if err != nil {
		return err
	}
	if o.previous.IsValid() && state.previous != o.previous {
		return errProfileTaken
	}
	if state.previous.IsValid() {
		if state.previous != want {
			return errProfileTaken
		}
		return nil
	}
	if !state.hasConfig {
		args := []string{"config", "init"}
		if state.support < celareSharedRules {
			args = append(args, "--continuity")
		}
		if err := c.run(ctx, nil, errors.New("could not create Celare's configuration. Check celare config path and retry setup"), args...); err != nil {
			return err
		}
	}
	query := o.profileQuery()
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
	if err != nil || cfg == nil {
		return failed
	}
	if got, err := cfg.profile(o.name, o.device, query); err != nil || got != want {
		return failed
	}
	if err := matchRouting(cfg.fullTunnel(o.name), state.fullTunnel); err != nil {
		return err
	}
	return cfg.checkRouting(state.support, state.fullTunnel)
}

// ProbeProfile uses Celare's isolated engine. The process may succeed even
// when a node failed, so require a positive result for exactly this profile.
func ProbeProfile(ctx context.Context, binary, configDir, name string) error {
	return (celareCLI{binary, configDir}).probe(ctx, name, nil)
}

func (c celareCLI) probe(ctx context.Context, name string, requested *bool) error {
	cfg, err := readCelare(c.dir)
	if err != nil {
		return err
	}
	if cfg == nil {
		return errCelareConfig
	}
	full := cfg.fullTunnel(name)
	if requested != nil {
		if err := matchRouting(full, *requested); err != nil {
			return err
		}
	}
	support, err := c.routing(ctx, false)
	if err != nil {
		return err
	}
	if err := cfg.checkRouting(support, full); err != nil {
		return err
	}
	if endpoint, err := cfg.profile(name, "", ""); err != nil || !endpoint.IsValid() {
		return errors.New("could not find the configured Continuity profile. Review celare nodes list")
	}
	var data struct {
		Results []struct {
			Node   string
			OK     *bool
			Reason string
		}
	}
	failed := errors.New("Celare could not verify the new profile. Check the core installation and gateway connectivity, then retry celare nodes test for this profile")
	if err := c.run(ctx, &data, failed, "nodes", "test", "--timeout", "15s", "--", name); err != nil {
		return err
	}
	if len(data.Results) != 1 || data.Results[0].Node != name || data.Results[0].OK == nil {
		return failed
	}
	r := data.Results[0]
	if *r.OK {
		if r.Reason != "" {
			return failed
		}
		return nil
	}
	// Only a structured local route error on the requested profile is
	// actionable. Keep arbitrary output and target errors private.
	switch r.Reason {
	case "no_ipv4_route":
		return errNoIPv4Route
	case "no_ipv6_route":
		return errNoIPv6Route
	case "no_default_route":
		return errNoRoute
	}
	return failed
}
