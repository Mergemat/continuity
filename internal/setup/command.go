// Package setup pairs a Mac with a dedicated Continuity gateway over SSH.
package setup

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/Mergemat/continuity/internal/relay"
)

const help = `Set up a Linux VPS and add it to Celare on this Mac.

  continuity setup root@YOUR_VPS
  continuity setup my-ssh-alias --name Home --port 9443

Use an existing root SSH login. Host keys and passwords are handled by
OpenSSH. The gateway needs systemd 247+, Python 3.8+ and access to GitHub.
The final probe leaves your active connection in place.
Celare 0.4.0+ uses your existing routing rules by default. Shared routing
requires one public IP resolver over HTTPS for global DNS.

  --name NAME       Profile in Celare (default My VPS)
  --port N          Gateway TCP and UDP port (default 8443)
  --session         Share one padded TLS connection for TCP, UDP and DNS.
                    Requires Celare 0.4.8+. Can resume brief interruptions.
  --all-ports       Allow all public TCP/UDP destinations except DNS port 53
  --full-tunnel     Use separate routing for this profile (Celare 0.3.1+).
                    Ignore all global rules, including blocks. DNS via 1.1.1.1.
  --ssh-port N      Override the SSH port configured on your Mac
  --address IP      Public gateway address for SSH aliases or single-IP NAT
  --alternate IP    Pair a new gateway using IPv4 and IPv6 on the same port.
                    Both addresses must belong to the VPS, without NAT.
                    Use a literal SSH host or give the primary with --address.
                    Repeat both addresses on retries and upgrades.
  --upgrade-gateway Upgrade only a paired gateway. Restarts its service.
                    Use the original SSH destination, ports and profile name.
  --dry-run         Show the plan without connecting or making changes
  --yes             Skip confirmation. Full tunnel still needs --full-tunnel.
`

type options struct {
	target, address, alternate, name, device     string
	port, sshPort                                int
	yes, dry, allPorts, fullTunnel, app, session bool
	upgrade                                      bool
	previous                                     netip.AddrPort
	pinned                                       *x509.Certificate // local only, never a command-line flag
}

var (
	sshName     = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,252}$`)
	profileName = regexp.MustCompile(`^[\pL\pN][\pL\pN ._-]{0,47}$`)
)

func parseOptions(args []string) (options, error) {
	var o options
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.name, "name", "My VPS", "")
	fs.IntVar(&o.port, "port", 8443, "")
	fs.IntVar(&o.sshPort, "ssh-port", 0, "")
	fs.StringVar(&o.address, "address", "", "")
	fs.Func("alternate", "", func(value string) error {
		ip, err := gatewayIP(value)
		if err != nil || o.alternate != "" {
			return errors.New("provide one alternate IP")
		}
		o.alternate = ip.String()
		return nil
	})
	fs.BoolVar(&o.dry, "dry-run", false, "")
	fs.BoolVar(&o.session, "session", false, "")
	fs.BoolVar(&o.allPorts, "all-ports", false, "")
	fs.BoolVar(&o.fullTunnel, "full-tunnel", false, "")
	fs.BoolVar(&o.yes, "yes", false, "")
	fs.BoolVar(&o.app, "app", false, "")
	fs.BoolVar(&o.upgrade, "upgrade-gateway", false, "")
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
	if o.app && (!o.yes || o.dry || o.target == "") {
		return o, errors.New("the Celare app must provide a confirmed setup and an SSH destination")
	}
	if o.upgrade && (o.app || o.fullTunnel) {
		return o, errors.New("--upgrade-gateway is a Terminal-only operation that preserves the saved routing mode")
	}
	badSSH := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "ssh-port" && (o.sshPort < 1 || o.sshPort > 65535) {
			badSSH = true
		}
	})
	if o.port < 1024 || o.port > 65535 || badSSH {
		return o, errors.New("use a gateway port from 1024 to 65535 and an SSH port from 1 to 65535")
	}
	if !profileName.MatchString(o.name) || strings.TrimSpace(o.name) != o.name {
		return o, errors.New("use a profile name of 1–48 characters with letters, digits, spaces, periods, underscores or hyphens")
	}
	if o.address != "" {
		a, err := gatewayIP(o.address)
		if err != nil {
			return o, err
		}
		o.address = a.String()
	}
	return o, nil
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
		return errors.New("--alternate requires --address or a literal IP as the SSH host")
	}
	// Mirror the public destination policy in the installer. Documentation
	// networks stay available for examples and isolated pairing tests.
	valid := func(ip netip.Addr) bool {
		if relay.ValidResolverIP(ip) {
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
		if o.address == "" {
			o.address = host
		} else if o.alternate != "" && o.address != host {
			return errors.New("with --alternate, the SSH host IP must match the primary address")
		}
		if user == "" {
			user = "root"
		}
	} else if !sshName.MatchString(host) {
		return errors.New("enter an SSH alias, IP or root@hostname. Use --ssh-port for a custom port")
	}
	if err := checkAlternate(o.address, o.alternate); err != nil {
		return err
	}
	o.target = host
	if user != "" {
		o.target = user + "@" + host
	}
	// Stable on retries. Identity material is generated separately at random.
	id := sha256.Sum256([]byte(fmt.Sprintf("%s/%d/%d", o.target, o.sshPort, o.port)))
	o.device = fmt.Sprintf("mac-%x", id[:8])
	return nil
}

func ask(in *bufio.Reader, out io.Writer, prompt string) (string, error) {
	fmt.Fprint(out, prompt)
	s, err := in.ReadString('\n')
	if err != nil {
		return "", errors.New("no input received. Run setup in a terminal or use --dry-run")
	}
	return strings.TrimSpace(s), nil
}

func confirm(in *bufio.Reader, out io.Writer, prompt string) error {
	s, err := ask(in, out, prompt+" [y/N] ")
	if err != nil {
		return err
	}
	switch strings.ToLower(s) {
	case "y", "yes":
		return nil
	default:
		return errors.New("setup cancelled")
	}
}

const fullTunnelNotice = "Full tunnel for this profile only. Global rules, including blocks and direct routes, will not apply. DNS uses 1.1.1.1 over HTTPS through the tunnel. Other profiles keep their settings."

// An affirmative plan answer or --yes alone never authorizes skipping
// global rules. Keep this decision ahead of sudo, key generation and SSH.
func chooseRouting(ctx context.Context, c celareCLI, o *options, in *bufio.Reader, out io.Writer) error {
	state, err := c.check(ctx, *o)
	o.previous = state.previous
	if errors.Is(err, errNeedsFullTunnel) && !o.yes {
		fmt.Fprintln(out, "\nYour shared Celare settings include routing or DNS options that Continuity cannot use.")
		fmt.Fprintln(out, fullTunnelNotice)
		if err := confirm(in, out, fmt.Sprintf("Create %q with its own full tunnel?", o.name)); err != nil {
			return err
		}
		o.fullTunnel = true
		return nil
	}
	return err
}

// Run performs explicit first-time setup. It never connects the system tunnel.
func Run(ctx context.Context, args []string, stdin io.Reader, out io.Writer) error {
	o, err := parseOptions(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(out, help)
		return nil
	}
	if err != nil {
		return err
	}
	if o.app {
		// The application consumes only fixed, local events. Even hostile
		// remote stderr cannot forge progress or a successful health check.
		return appRun(out, func(progress func(int, string)) error {
			return setup(ctx, o, strings.NewReader(""), io.Discard, progress)
		})
	}
	return setup(ctx, o, stdin, out, func(i int, label string) {
		fmt.Fprintf(out, "[%d/4] %s\n", i, label)
	})
}

func setup(ctx context.Context, o options, stdin io.Reader, out io.Writer, progress func(int, string)) error {
	var err error
	in := bufio.NewReader(stdin)
	if o.target == "" {
		if o.yes || o.dry {
			return errors.New("provide a destination such as root@YOUR_VPS")
		}
		o.target, err = ask(in, out, "VPS IP or SSH alias: ")
		if err != nil {
			return err
		}
	}
	if err = o.destination(); err != nil {
		return err
	}
	fmt.Fprintf(out, "\n  Gateway   %s    TCP + UDP %d\n  Profile   %s    Celare\n", o.target, o.port, o.name)
	if o.session {
		fmt.Fprintln(out, "  Session   One shared TLS connection with recovery for brief interruptions.")
	}
	if o.allPorts {
		fmt.Fprintln(out, "  Access    All public TCP and UDP ports except 53 (tunnel DNS)")
	} else {
		fmt.Fprintln(out, "  Access    Web only (TCP 80/443, UDP 443). Add --all-ports for other apps.")
	}
	if o.fullTunnel {
		fmt.Fprintln(out, "\n"+fullTunnelNotice)
	}
	if o.sshPort != 0 {
		fmt.Fprintf(out, "  SSH port  %d\n", o.sshPort)
	}
	if o.address != "" && !strings.HasSuffix(o.target, "@"+o.address) {
		fmt.Fprintf(out, "  Public IP %s\n", o.address)
	}
	if o.alternate != "" {
		fmt.Fprintf(out, "  Alternate %s    TCP + UDP %d\n", o.alternate, o.port)
	}
	if o.upgrade {
		fmt.Fprintln(out, "\nUpgrade only the matching managed gateway. Restarting it interrupts current sessions.")
		fmt.Fprintln(out, "Use an independent SSH connection. Certificates, routing and the Mac core stay unchanged.")
	} else {
		fmt.Fprintln(out, "\nInstall the Mac core and a systemd service on the VPS, then test the profile.")
		fmt.Fprintln(out, "Your active VPN, SSH settings and firewall rules stay unchanged.")
	}
	if o.dry {
		if !o.fullTunnel && !o.upgrade {
			fmt.Fprintln(out, "Celare 0.4.0+ shares existing routing rules by default. A separate full tunnel requires your consent.")
		}
		fmt.Fprintln(out, "\nDry run. No files changed and no connection made.")
		return nil
	}
	if runtime.GOOS != "darwin" {
		return errors.New("run continuity setup on your Mac. The Linux gateway is installed over SSH")
	}
	if os.Geteuid() == 0 {
		return errors.New("run setup as your normal Mac user. Only the core installation needs sudo")
	}
	if err := checkRelease(); err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return errors.New("could not find the macOS home folder")
	}
	dir := filepath.Join(home, ".config", "celare")
	if override := os.Getenv("CELARE_CONFIG_DIR"); override != "" && filepath.Clean(override) != dir {
		return errors.New("unset CELARE_CONFIG_DIR so setup uses the same profiles as the Celare service")
	}
	if o.upgrade {
		return upgradeGateway(ctx, dir, o, in, out)
	}
	binary, err := exec.LookPath("celare")
	if err != nil {
		binary = "/Applications/Celare.app/Contents/Resources/celare"
	}
	if st, err := os.Stat(binary); err != nil || !st.Mode().IsRegular() || !filepath.IsAbs(binary) {
		return errors.New("install the client first with brew install --cask mergemat/tap/celare")
	}
	core, err := locateCore(ctx)
	if err != nil {
		return err
	}
	c := celareCLI{binary, dir}
	if err = chooseRouting(ctx, c, &o, in, out); err != nil {
		return err
	}
	if !o.yes {
		if err = confirm(in, out, "\nContinue?"); err != nil {
			return err
		}
	}
	fmt.Fprintln(out)
	progress(1, "Preparing the core and a device identity on this Mac")
	// An existing profile is never a first pairing. Refuse missing or
	// changed identities before requesting administrator access or SSH.
	var deviceCert []byte
	if o.previous.IsValid() {
		deviceCert, err = existingPairing(dir, &o)
		if err != nil {
			return fmt.Errorf("saved pairing: %w", err)
		}
	}
	if err = ensureCore(ctx, core, o.app); err != nil {
		return err
	}
	if !o.previous.IsValid() {
		deviceCert, err = firstPairing(dir, &o)
		if err != nil {
			return fmt.Errorf("device identity: %w", err)
		}
	}
	progress(2, "Installing or checking the gateway over SSH")
	gateway, err := provision(ctx, o, deviceCert, out)
	if err != nil {
		return err
	}
	progress(3, "Verifying the gateway certificate and saving the Celare profile")
	expires, err := savePairing(dir, o.device, gateway.ip, gateway.pem)
	if err != nil {
		return fmt.Errorf("gateway identity: %w", err)
	}
	if err = c.addProfile(ctx, o, gateway.ip); err != nil {
		return err
	}
	progress(4, "Testing the profile without switching your VPN")
	if err = c.probe(ctx, o.name, &o.fullTunnel); err != nil {
		if errors.Is(err, errRoutingMismatch) {
			return err
		}
		if errors.Is(err, errNoIPv4Route) || errors.Is(err, errNoIPv6Route) || errors.Is(err, errNoRoute) {
			return fmt.Errorf("%w: %w\nYour profile is saved. After reconnecting run celare nodes test -- %q", errSetupProbe, err, o.name)
		}
		return fmt.Errorf("%w: %w\nThe profile is saved. Check TCP and UDP port %d on your VPS and provider firewall, then run celare nodes test %q", errSetupProbe, err, o.port, o.name)
	}
	fmt.Fprintf(out, "\nThe HTTPS check passed. Pairing expires at %s. Repeating setup does not renew it.\n", expires.Format("2006-01-02 15:04:05 UTC"))
	var service struct{ Installed, Running, Reachable bool }
	if err := c.run(ctx, &service, errors.New("unable to read Celare service status"), "service", "status"); err != nil || !service.Installed || !service.Running || !service.Reachable {
		fmt.Fprintln(out, "Before connecting, run celare service install. Replacing an existing service may interrupt an active VPN.")
	}
	fmt.Fprintf(out, "Select %q in Celare. If already connected, this switches your VPN immediately. Otherwise click Connect.\n", o.name)
	fmt.Fprintf(out, "To try it with rollback, run celare connect %q --confirm 60s\n", o.name)
	fmt.Fprintln(out, "Run celare confirm with the returned ID to keep the connection.")
	return nil
}
