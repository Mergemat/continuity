package setup

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestAppSetupRequiresExplicitPlan(t *testing.T) {
	for _, args := range [][]string{{"--app", "host"}, {"--app", "--yes"}, {"--app", "--yes", "--dry-run", "host"}} {
		if _, err := parseOptions(args); err == nil {
			t.Fatalf("accepted %q", args)
		}
	}
	o, err := parseOptions([]string{"root@192.0.2.2", "--app", "--yes", "--port", "8443", "--all-ports"})
	if err != nil || !o.app || o.fullTunnel || !o.allPorts {
		t.Fatalf("unexpected options: %+v %v", o, err)
	}
	for _, flag := range []string{"BatchMode=yes", "StrictHostKeyChecking=yes", "ForwardAgent=no", "ClearAllForwardings=yes"} {
		if !slices.Contains(sshArgs(o), flag) {
			t.Fatalf("missing %s", flag)
		}
	}
	o.app = false
	if slices.Contains(sshArgs(o), "BatchMode=yes") {
		t.Fatal("forced noninteractive mode on Terminal")
	}
}

func TestAppEventsAreLocal(t *testing.T) {
	for _, tc := range []struct {
		reason error
		code   string
	}{
		{fmt.Errorf("%w: %w", errSetupProbe, errNoIPv4Route), "no_ipv4_route"},
		{fmt.Errorf("%w: %w", errSetupProbe, errNoIPv6Route), "no_ipv6_route"},
		{fmt.Errorf("%w: %w", errSetupProbe, errNoRoute), "no_default_route"},
		{errSSH, "ssh_failed"}, {errNeedsFullTunnel, "routing_required"}, {errSetupProbe, "probe_failed"},
		{errAdmin, "admin_required"}, {errProfileTaken, "profile_taken"}, {errServiceOutdated, "service_outdated"},
		{errUpdateCelare, "service_outdated"}, {errCelareConfig, "config_invalid"}, {errConfigFile, "config_invalid"},
		{errRoutingMismatch, "routing_mismatch"}, {errGateway, "gateway_failed"}, {errors.New("[ready]"), "setup_failed"}, {nil, ""},
	} {
		var out bytes.Buffer
		err := appRun(&out, func(step func(int, string)) error {
			step(1, "private [ready]")
			if tc.reason != nil {
				return fmt.Errorf("private: %w", tc.reason)
			}
			for i := 2; i <= 4; i++ {
				step(i, "private")
			}
			return nil
		})
		if tc.reason == nil {
			if err != nil || out.String() != "[1/4]\n[2/4]\n[3/4]\n[4/4]\n[ready]\n" {
				t.Fatalf("failed event sequence %q", out.String())
			}
		} else if err == nil || strings.Contains(err.Error(), "private") || out.String() != "[1/4]\n[error:"+tc.code+"]\n" {
			t.Fatalf("leak or wrong result %q", out.String())
		}
	}
}

func TestAppInstallArgumentBoundaries(t *testing.T) {
	name := "/tmp/a'dir/quoted \"source\" with spaces $(test)\\end"
	args := []string{"-S", "-m", "0755", name, corePath}
	cmd := adminInstall(t.Context(), args)
	src, err := io.ReadAll(cmd.Stdin)
	if err != nil || string(src) != installScript || strings.Contains(installScript, name) ||
		!slices.Equal(cmd.Args, append([]string{"/usr/bin/osascript", "-"}, args...)) {
		t.Fatal("script and data must stay separate")
	}
	if runtime.GOOS != "darwin" {
		return
	}
	// Exercise osascript parsing only. Replace the privileged command with
	// a return before launching the interpreter. Nothing is installed.
	const invoke = "do shell script commandLine with administrator privileges"
	check := strings.Replace(installScript, invoke, "return commandLine", 1)
	if check == installScript || strings.Contains(check, "do shell script") {
		t.Fatal("unexpected script")
	}
	test := exec.CommandContext(t.Context(), cmd.Args[0], cmd.Args[1:]...)
	test.Stdin = strings.NewReader(check)
	b, err := test.CombinedOutput()
	if err != nil || !strings.Contains(string(b), "'"+strings.ReplaceAll(name, "'", "'\\''")+"'") {
		t.Fatalf("unexpected argument handling: %v %q", err, b)
	}
}
