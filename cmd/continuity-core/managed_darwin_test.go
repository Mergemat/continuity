package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestManagedFlowsStartup(t *testing.T) {
	// Run only the early validation paths. No client identity, interface or
	// remote endpoint is configured, and no gateway can be contacted.
	for _, tc := range []struct {
		config string
		kind   int
		want   string
	}{
		{"", unix.SOCK_DGRAM, "missing managed configuration"},
		{"{\"unknown_field\":true}", unix.SOCK_DGRAM, "unknown field"},
		{"{\"limit\":1025}", unix.SOCK_DGRAM, "invalid flow limit"},
		{"{}", unix.SOCK_STREAM, "expected a managed datagram control socket"},
		{"{}", unix.SOCK_DGRAM, "requires a bound uplink"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			p, err := unix.Socketpair(unix.AF_UNIX, tc.kind, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, fd := range p {
				unix.CloseOnExec(fd)
			}
			defer unix.Close(p[0])
			f := os.NewFile(uintptr(p[1]), "flow-control")
			defer f.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCoreChild$")
			cmd.Env = append(os.Environ(), "CONTINUITY_CHILD_CONFIG=--managed-flows")
			cmd.ExtraFiles = []*os.File{f}
			cmd.Stdin = strings.NewReader(tc.config)
			out, err := cmd.CombinedOutput()
			if err == nil || !bytes.Contains(out, []byte(tc.want)) || bytes.Contains(out, []byte("continuity-ready-v1")) {
				t.Fatalf("unexpected startup result %q (%v)", out, err)
			}
		})
	}
}

func TestManagedLifecycle(t *testing.T) {
	for _, end := range []string{"eof", "unknown", "failed-check"} {
		t.Run(end, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			input, commands := io.Pipe()
			defer input.Close()
			defer commands.Close()
			output, replies := io.Pipe()
			defer output.Close()
			defer replies.Close()
			stop := context.AfterFunc(ctx, func() { output.Close(); input.Close() })
			defer stop()
			done := make(chan error, 1)
			checks := 0
			failure := errors.New("check failed")
			verify := func(context.Context) error {
				checks++
				if end == "failed-check" && checks == 3 {
					return failure
				}
				return nil
			}
			serve := func(ready func()) error { ready(); <-ctx.Done(); return nil }
			go func() { done <- manage(ctx, cancel, bufio.NewScanner(input), replies, verify, nil, serve) }()
			ready := bufio.NewReader(output)
			for i := range 2 {
				if i == 1 {
					if _, err := io.WriteString(commands, "check\n"); err != nil {
						t.Fatal(err)
					}
				}
				line, err := ready.ReadString('\n')
				if err != nil || line != "continuity-ready-v1\n" {
					t.Fatalf("readiness %q err=%v", line, err)
				}
			}
			want := 2
			var wantErr error
			switch end {
			case "eof":
				commands.Close()
			case "unknown":
				io.WriteString(commands, "other\n")
			case "failed-check":
				io.WriteString(commands, "check\n")
				want = 3
				wantErr = failure
			}
			select {
			case err := <-done:
				if !errors.Is(err, wantErr) || checks != want || !errors.Is(ctx.Err(), context.Canceled) {
					t.Fatalf("result %v, checks %d, context %v", err, checks, ctx.Err())
				}
			case <-time.After(time.Second):
				t.Fatal("managed server did not stop")
			}
		})
	}
}
