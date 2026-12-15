// Package setup pairs a Mac with a dedicated Continuity gateway over SSH.
package setup

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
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
	"time"
)

const help = `Set up a Linux VPS and add it to Celare on this Mac.

  continuity setup root@YOUR_VPS
  continuity setup my-ssh-alias --name Home --port 9443

Use an existing root SSH login. Host keys and passwords are handled by
OpenSSH. The gateway needs systemd 247+, Python 3.8+ and access to GitHub.
The final probe leaves your active connection in place.

  --name NAME       Profile in Celare (default My VPS)
  --port N          Gateway TCP and UDP port (default 8443)
  --all-ports       Allow all public TCP/UDP destinations except DNS port 53
  --ssh-port N      Override the SSH port configured on your Mac
  --address IP      Public gateway address if the server is behind NAT
  --dry-run         Show the plan without connecting or making changes
  --yes             Skip plan confirmation. Never remove rules automatically.
`

type options struct {
	target, address, name, device string
	port, sshPort                 int
	yes, dry, allPorts            bool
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
	fs.BoolVar(&o.dry, "dry-run", false, "")
	fs.BoolVar(&o.allPorts, "all-ports", false, "")
	fs.BoolVar(&o.yes, "yes", false, "")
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
		}
		if user == "" {
			user = "root"
		}
	} else if !sshName.MatchString(host) {
		return errors.New("enter an SSH alias, IP or root@hostname. Use --ssh-port for a custom port")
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
	if o.allPorts {
		fmt.Fprintln(out, "  Access    All public TCP and UDP ports except 53 (tunnel DNS)")
	} else {
		fmt.Fprintln(out, "  Access    Web only (TCP 80/443, UDP 443). Add --all-ports for other apps.")
	}
	if o.sshPort != 0 {
		fmt.Fprintf(out, "  SSH port  %d\n", o.sshPort)
	}
	if o.address != "" && !strings.HasSuffix(o.target, "@"+o.address) {
		fmt.Fprintf(out, "  Public IP %s\n", o.address)
	}
	fmt.Fprintln(out, "\nInstall the Mac core and a systemd service on the VPS, then test the profile.")
	fmt.Fprintln(out, "Your active VPN, SSH settings and firewall rules stay unchanged.")
	if o.dry {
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
	err = CheckCelare(ctx, binary, dir, o.name, o.device, o.allPorts)
	starter := errors.Is(err, ErrStarterRule)
	if err != nil && (!starter || o.yes) {
		return err
	}
	if !o.yes {
		if err = confirm(in, out, "\nContinue?"); err != nil {
			return err
		}
	}
	if starter {
		fmt.Fprintln(out, "\nCelare's starter rule bypasses the VPN for local networks. Continuity needs a configuration without split rules. Removing it changes LAN routing for ALL profiles.")
		if err = confirm(in, out, "Back up config.toml and remove only the default local rule?"); err != nil {
			return err
		}
	}
	fmt.Fprintln(out, "\n[1/4] Preparing the core and a device identity on this Mac")
	if err = ensureCore(ctx, core); err != nil {
		return err
	}
	deviceCert, err := PrepareDevice(dir, o.device)
	if err != nil {
		return fmt.Errorf("device identity: %w", err)
	}
	fmt.Fprintln(out, "[2/4] Installing or checking the gateway over SSH")
	gateway, err := provision(ctx, o, deviceCert, out)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "[3/4] Verifying the gateway certificate and saving the Celare profile")
	if err = SaveGateway(dir, o.device, gateway.ip, gateway.pem); err != nil {
		return fmt.Errorf("gateway identity: %w", err)
	}
	if starter {
		if err = removeStarter(ctx, binary, dir, o, out); err != nil {
			return err
		}
	}
	if err = AddProfile(ctx, binary, dir, o.name, o.device, gateway.ip, o.port, o.allPorts); err != nil {
		return err
	}
	fmt.Fprintln(out, "[4/4] Testing the profile without switching your VPN")
	if err = ProbeProfile(ctx, binary, dir, o.name); err != nil {
		return fmt.Errorf("%w\nThe profile is saved. Check TCP and UDP port %d on your VPS and provider firewall, then run celare nodes test %q", err, o.port, o.name)
	}
	fmt.Fprintln(out, "\nThe HTTPS check passed. Certificates are valid for up to 90 days.")
	var service struct{ Installed, Running, Reachable bool }
	c := celareCLI{binary, dir}
	if err := c.run(ctx, &service, errors.New("unable to read Celare service status"), "service", "status"); err != nil || !service.Installed || !service.Running || !service.Reachable {
		fmt.Fprintln(out, "Before connecting, run celare service install. Replacing an existing service may interrupt an active VPN.")
	}
	fmt.Fprintf(out, "Select %q in Celare. If already connected, this switches your VPN immediately. Otherwise click Connect.\n", o.name)
	fmt.Fprintf(out, "To try it with rollback, run celare connect %q --confirm 60s\n", o.name)
	fmt.Fprintln(out, "Run celare confirm with the returned ID to keep the connection.")
	return nil
}

func removeStarter(ctx context.Context, cli, dir string, o options, out io.Writer) error {
	// Only the exact starter rule is eligible. Never edit custom split rules.
	if !errors.Is(CheckCelare(ctx, cli, dir, o.name, o.device, o.allPorts), ErrStarterRule) {
		return errors.New("Celare settings changed during setup. Review them and retry")
	}
	cfg, err := readSettingsFile(dir)
	if err != nil {
		return err
	}
	backup, err := os.CreateTemp(dir, "config.before-continuity-*.toml")
	if err != nil {
		return err
	}
	_, writeErr := backup.Write(cfg)
	if err = errors.Join(writeErr, backup.Close()); err != nil {
		return err
	}
	fmt.Fprintln(out, "Backup saved in the Celare config directory as", filepath.Base(backup.Name()))
	if !errors.Is(CheckCelare(ctx, cli, dir, o.name, o.device, o.allPorts), ErrStarterRule) {
		return errors.New("Celare settings changed. Check your rules before retrying")
	}
	if current, err := readSettingsFile(dir); err != nil || !bytes.Equal(current, cfg) {
		return errors.New("Celare settings changed. Retry to back up the new configuration")
	}
	bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(bounded, cli, "rules", "remove", "local", "--json")
	cmd.Env = append(os.Environ(), "CELARE_CONFIG_DIR="+dir)
	if cmd.Run() != nil {
		return errors.New("unable to remove the starter rule. Check celare rules list")
	}
	return CheckCelare(ctx, cli, dir, o.name, o.device, o.allPorts)
}
