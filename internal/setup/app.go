package setup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
)

var (
	errAdmin           = errors.New("the Mac core requires administrator approval. Retry from Terminal as your normal user")
	errSSH             = errors.New("SSH failed. Verify the same login in Terminal, then retry setup")
	errGateway         = errors.New("gateway installation failed. Resolve the VPS error above and run setup again")
	errServiceOutdated = errors.New("Celare's background service and CLI versions differ. Run celare service install, then retry setup")
	errSetupProbe      = errors.New("the connection test failed")
)

// Progress is independent of the human-readable Terminal output. Never echo
// the command line, device, remote error, SSH output or profile to the app.
func appRun(out io.Writer, run func(func(int, string)) error) error {
	err := run(func(step int, _ string) {
		fmt.Fprintf(out, "[%d/4]\n", step)
	})
	if err == nil {
		fmt.Fprintln(out, "[ready]")
		return nil
	}
	code := "setup_failed"
	switch {
	case errors.Is(err, errSSH):
		code = "ssh_failed"
	case errors.Is(err, errNeedsFullTunnel):
		code = "routing_required"
	case errors.Is(err, errRoutingMismatch):
		code = "routing_mismatch"
	case errors.Is(err, errNoIPv4Route):
		code = "no_ipv4_route"
	case errors.Is(err, errNoIPv6Route):
		code = "no_ipv6_route"
	case errors.Is(err, errNoRoute):
		code = "no_default_route"
	case errors.Is(err, errSetupProbe):
		code = "probe_failed"
	case errors.Is(err, errAdmin):
		code = "admin_required"
	case errors.Is(err, errPairingExpired):
		code = "pairing_expired"
	case errors.Is(err, errProfileTaken):
		code = "profile_taken"
	case errors.Is(err, errServiceOutdated), errors.Is(err, errUpdateCelare):
		code = "service_outdated"
	case errors.Is(err, errCelareConfig), errors.Is(err, errConfigFile):
		code = "config_invalid"
	case errors.Is(err, errGateway):
		code = "gateway_failed"
	}
	fmt.Fprintf(out, "[error:%s]\n", code)
	return fmt.Errorf("Celare setup did not finish (%s)", code)
}

// Only /usr/bin/install needs elevation. Pass its arguments as data to a
// fixed script. macOS owns the authentication prompt and all credentials.
const installScript = `on run argv
	set commandLine to "/usr/bin/install"
	repeat with arg in argv
		set commandLine to commandLine & " " & quoted form of (contents of arg)
	end repeat
	do shell script commandLine with administrator privileges
end run
`

func adminInstall(ctx context.Context, args []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/usr/bin/osascript", append([]string{"-"}, args...)...)
	cmd.Stdin = strings.NewReader(installScript)
	return cmd
}
