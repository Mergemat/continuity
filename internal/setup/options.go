package setup

import (
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"

	"github.com/Mergemat/continuity/internal/relay"
)

type options struct {
	target, address, alternate, name, device, cover string
	port                                            int
	yes, allPorts, fullTunnel, app                  bool
	upgrade, check                                  bool
	prefer, dns, newAddress                         string
	set                                             map[string]bool
	editor                                          *Editor
	trial                                           *updateEvent
	servicePort                                     int
	unknownCoverPort                                bool
}

var (
	numericHost = regexp.MustCompile(`^[0-9.]+$`)
	sshName     = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,252}$`)
	profileName = regexp.MustCompile(`^[\pL\pN][\pL\pN ._-]{0,47}$`)
	coverDomain = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)
)

func parseOptions(args []string) (options, error) {
	return parseArgs(args, nil)
}

func parseArgs(args []string, editor *Editor) (options, error) {
	o := options{editor: editor, set: make(map[string]bool)}
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.name, "name", "My VPS", "")
	fs.IntVar(&o.port, "port", 8444, "")
	fs.Func("alternate", "", func(value string) error {
		if value == "none" && editor != nil && o.alternate == "" {
			o.alternate = "none"
			return nil
		}
		ip, err := gatewayIP(value)
		if err != nil || o.alternate != "" {
			return errors.New("provide one alternate IP")
		}
		o.alternate = ip.String()
		return nil
	})
	fs.BoolVar(&o.allPorts, "all-ports", false, "")
	fs.BoolVar(&o.fullTunnel, "full-tunnel", false, "")
	fs.StringVar(&o.cover, "cover", "", "")
	fs.StringVar(&o.prefer, "prefer", "auto", "")
	fs.StringVar(&o.dns, "dns", "", "")
	if editor != nil {
		fs.StringVar(&o.newAddress, "address", "", "")
	}
	fs.BoolVar(&o.upgrade, "upgrade-gateway", false, "")
	fs.BoolVar(&o.check, "check", false, "")
	fs.BoolVar(&o.yes, "yes", false, "")
	fs.BoolVar(&o.app, "app", false, "")
	// Accept flags on either side of the single SSH destination.
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return o, err
			}
			return o, errors.New("check the options with continuity setup --help")
		}
		if fs.NArg() == 0 {
			break
		}
		if o.target != "" || fs.Arg(0) == "" {
			return o, errors.New("provide one SSH destination, for example root@YOUR_VPS")
		}
		o.target, args = fs.Arg(0), fs.Args()[1:]
	}
	if o.target == "" || o.app && !o.yes {
		return o, errors.New("provide an SSH destination and confirm setup")
	}
	var overrides bool
	fs.Visit(func(f *flag.Flag) {
		o.set[f.Name] = true
		switch f.Name {
		case "port", "alternate", "all-ports", "full-tunnel", "cover", "prefer", "dns", "address":
			overrides = true
		}
	})
	if editor != nil && (!o.set["name"] || !overrides || o.upgrade || o.check) {
		return o, errors.New("specify --name and at least one Flow setting to edit")
	}
	if o.check && !o.upgrade || o.upgrade && overrides {
		return o, errors.New("use --upgrade-gateway with the saved profile name and SSH host only")
	}
	if o.port < 1024 || o.port > 65535 {
		return o, errors.New("use a gateway port from 1024 to 65535")
	}
	if !profileName.MatchString(o.name) || strings.TrimSpace(o.name) != o.name {
		return o, errors.New("use a profile name of 1–48 characters with letters, digits, spaces, periods, underscores or hyphens")
	}
	if o.cover == "default" {
		o.cover = ""
	}
	if err := validateCover(o.cover); err != nil {
		return o, err
	}
	if o.dns == "default" {
		o.dns = ""
	}
	if o.dns != "" {
		if _, err := ResolverIP(o.dns); err != nil {
			return o, failure{"invalid_dns", err.Error()}
		}
	}
	switch o.prefer {
	case "auto":
		o.prefer = ""
	case "ipv4", "ipv6":
	default:
		return o, errors.New("use --prefer auto, ipv4 or ipv6")
	}
	if o.set["address"] {
		ip, err := gatewayIP(o.newAddress)
		if err != nil {
			return o, err
		}
		o.newAddress = ip.String()
	}
	return o, o.destination()
}

func (o options) coverHost() string {
	if o.cover == "" {
		return ""
	}
	host, _, _ := strings.Cut(o.cover, ":")
	return strings.ToLower(host)
}

func (o options) coverDest() string {
	if o.cover == "" {
		return ""
	}
	if strings.Contains(o.cover, ":") {
		return strings.ToLower(o.cover)
	}
	return strings.ToLower(o.cover) + ":443"
}

func gatewayIP(text string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(text)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() {
		return netip.Addr{}, errors.New("use a unicast gateway IP without a port or brackets")
	}
	return ip, nil
}

// Dual-stack gateways bind both public addresses directly. Global unicast
// alone includes private and carrier-grade NAT addresses.
func checkAlternate(primary, alternate string) error {
	if alternate == "" {
		return nil
	}
	if primary == "" {
		return errors.New("a second address requires an IP as the SSH host")
	}
	// Mirror the public destination policy in the installer. Documentation
	// networks stay available for examples and isolated pairing tests.
	valid := func(ip netip.Addr) bool {
		if relay.PublicIP(ip) {
			return true
		}
		for _, prefix := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "3fff::/20"} {
			if netip.MustParsePrefix(prefix).Contains(ip) {
				return true
			}
		}
		return false
	}
	a, err := gatewayIP(primary)
	b, altErr := gatewayIP(alternate)
	if err != nil || altErr != nil || a.Is4() == b.Is4() || !valid(a) || !valid(b) {
		return errors.New("dual-stack setup requires one public IPv4 address and one public IPv6 address on the same VPS")
	}
	return nil
}

func (o *options) destination() error {
	user, host, explicit := strings.Cut(o.target, "@")
	if !explicit {
		host = user
		user = ""
	} else if !sshName.MatchString(user) {
		return errors.New("use a normal SSH login such as root@YOUR_VPS")
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
		if !strings.Contains(host, ":") {
			return errors.New("only IPv6 addresses use brackets")
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if _, err = gatewayIP(host); err != nil {
			return err
		}
		host = ip.String()
		// SSH_CONNECTION sees the server's local interface. A public IP
		// supplied by the user can be on the other side of a NAT.
		o.address = host
		if user == "" {
			user = "root"
		}
	} else if !sshName.MatchString(host) || numericHost.MatchString(host) {
		return errors.New("enter an SSH alias, IP or root@hostname. Configure custom ports in your SSH alias")
	}
	if o.editor == nil {
		if err := o.validateNetwork(); err != nil {
			return err
		}
	}
	o.target = host
	if user != "" {
		o.target = user + "@" + host
	}
	// Stable on retries. Identity material is generated separately at random.
	id := sha256.Sum256([]byte(fmt.Sprintf("%s/%d", o.target, o.port)))
	o.device = fmt.Sprintf("flow-%x", id[:8])
	return nil
}
