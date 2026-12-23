package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/buildinfo"
)

func TestUpdateUsesSavedOptions(t *testing.T) {
	base := []string{"home", "--upgrade-gateway", "--name", "Home", "--check"}
	o, err := parseOptions(base)
	if err != nil || !o.upgrade || !o.check || o.name != "Home" || o.target != "home" {
		t.Fatalf("bad gateway check: %v, %v", o, err)
	}
	for _, option := range []string{"--port=8444", "--all-ports", "--full-tunnel", "--alternate=2001:db8::2"} {
		if _, err := parseOptions(append(base, option)); err == nil {
			t.Errorf("allowed pairing option %s during update", option)
		}
	}
	if _, err := parseOptions([]string{"home", "--check"}); err == nil {
		t.Fatal("check could create a pairing")
	}
}

func TestGatewayVersions(t *testing.T) {
	for _, tc := range []struct {
		from, to string
		want     int
	}{
		{"dev", "0.3.2", -1}, {"0.2.10", "0.3.2", -1}, {"0.3.2", "0.3.2", 0}, {"0.3.12", "0.3.2", 1}, {"1.0.0", "0.10.0", 1},
	} {
		if got, err := compareVersions(tc.from, tc.to); got != tc.want || err != nil {
			t.Errorf("%s → %s: %d, %v", tc.from, tc.to, got, err)
		}
	}
	for _, v := range []string{"v0.3.2", "3.2", "0.1.0-preview", "0.1.0\n[ready]", ""} {
		if _, err := compareVersions(v, "0.3.2"); err == nil {
			t.Errorf("accepted %q", v)
		}
	}
}

func TestGatewayPolicy(t *testing.T) {
	i := layouts("/opt", "/etc/systemd/system", 8444)[0]
	r := request{Address: "192.0.2.1", Port: 8444}
	const raw = `{"identity":"gateway","listen":"0.0.0.0:8444","datagrams":true,"devices":[{"certificate":"device.pem","udp":true}]}`
	if got, err := i.replacement(r, []byte(raw)); err != nil || got != nil {
		t.Fatalf("rewrote Flow: %s %v", got, err)
	}
	for _, bad := range []string{raw + "{}", strings.Replace(raw, "8444", "8445", 1), strings.Replace(raw, "0.0.0.0", "192.0.2.9", 1), strings.Replace(raw, "device.pem", "other.pem", 1), strings.Replace(raw, `"udp"`, `"web":true,"udp"`, 1), strings.Replace(raw, "datagrams", "unknown", 1)} {
		if _, err := i.replacement(r, []byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	r.AllPorts = true
	if _, err := i.replacement(r, []byte(raw)); err == nil {
		t.Fatal("silently changed grant")
	}
}

func TestUpdateCommitOrRestore(t *testing.T) {
	for _, tc := range []struct {
		name, want   string
		failedStarts int
		confirm      bool
	}{
		{"migrate", "done", 0, true}, {"reject", "restored", 0, false}, {"failed start", "restored", 1, true}, {"failed rollback", "rollback_failed", 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			i := installation{binary: filepath.Join(dir, "continuity"), config: filepath.Join(dir, "server.json")}
			src := filepath.Join(dir, "new")
			for file, data := range map[string]string{src: "new", i.binary: "old", i.config: "settings"} {
				if err := os.WriteFile(file, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			files := func(binary, config string) {
				t.Helper()
				for path, want := range map[string]string{i.binary: binary, i.config: config} {
					if b, err := os.ReadFile(path); err != nil || string(b) != want {
						t.Fatalf("%s: %q, %v", path, b, err)
					}
				}
			}
			starts := 0
			restart := func() error {
				starts++
				if starts == 1 {
					files("new", "flow")
				} else {
					files("old", "settings")
				}
				if starts <= tc.failedStarts {
					return errors.New("failed start")
				}
				return nil
			}
			got := i.replace(src, []byte("flow"), restart, func() bool {
				if tc.failedStarts > 0 {
					t.Fatal("probed after a failed start")
				}
				return tc.confirm
			})
			if got != tc.want {
				t.Fatalf("got %s", got)
			}
			if got == "done" {
				files("new", "flow")
			} else {
				files("old", "settings")
			}
			backup, err := filepath.Glob(filepath.Join(dir, ".update-*"))
			if err != nil || (len(backup) > 0) != (got == "rollback_failed") {
				t.Fatalf("unexpected backup state %v", backup)
			}
		})
	}
}

func TestGatewayNeedsExplicitApproval(t *testing.T) {
	ctx := t.Context()
	for _, s := range []string{"", "N", "\n", "Y"} {
		if approve(ctx, strings.NewReader(s), time.Second) != (s == "Y") {
			t.Errorf("vote %q", s)
		}
	}
	r, w := io.Pipe()
	defer w.Close()
	if approve(ctx, r, time.Millisecond) {
		t.Fatal("accepted timeout")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if approve(cancelled, strings.NewReader("Y"), time.Second) {
		t.Fatal("accepted cancellation")
	}
}

func TestUpdateExchange(t *testing.T) {
	for _, tc := range []struct {
		name, phase, votes string
		check              bool
		prep, probe, want  error
	}{
		{"check", "", "", true, nil, nil, nil}, {"preflight", "", "", false, active, nil, active},
		{"success", "done", "YY", false, nil, nil, nil}, {"failed HTTPS", "restored", "YN", false, nil, probeFailed, rolledBack},
		{"lost ACK", "", "YY", false, nil, nil, interrupted}, {"failed restore", "rollback_failed", "YN", false, nil, probeFailed, rollbackFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, in bytes.Buffer
			e := json.NewEncoder(&out)
			e.Encode(updateEvent{Phase: "inspect", From: "0.2.6", To: buildinfo.Version})
			e.Encode(updateEvent{Phase: "test"})
			if tc.phase != "" {
				e.Encode(updateEvent{Phase: tc.phase})
			}
			o := options{check: tc.check}
			got := o.exchange(&out, &in, func() error {
				if tc.check {
					t.Fatal("check touched helper")
				}
				return tc.prep
			}, func() error { return tc.probe }, func(int, string) {})
			if !errors.Is(got, tc.want) || in.String() != tc.votes {
				t.Fatalf("votes %q, error %v", in.String(), got)
			}
		})
	}
}
