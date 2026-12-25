package flowcore

import (
	"bufio"
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

type rebindScript struct {
	prepared                  bool
	prepares, commits, aborts int
	block                     chan struct{}
}

func (s *rebindScript) Prepare(ctx context.Context, name string, index int, ip string) error {
	s.prepares++
	if s.block != nil {
		close(s.block)
		<-ctx.Done()
		return ctx.Err()
	}
	if s.prepared || name != "en2" || index != 9 || ip != "2001:db8::1" {
		return errors.New("untrusted request")
	}
	s.prepared = true
	return nil
}
func (s *rebindScript) Commit() error {
	if !s.prepared {
		return errors.New("nothing prepared")
	}
	s.prepared = false
	s.commits++
	return nil
}
func (s *rebindScript) Abort() {
	if s.prepared {
		s.aborts++
	}
	s.prepared = false
}

func TestManagedRebind(t *testing.T) {
	for _, end := range []string{"normal", "eof", "unknown", "oversized"} {
		t.Run(end, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			commands, in := io.Pipe()
			replies, out := io.Pipe()
			defer in.Close()
			defer commands.Close()
			defer replies.Close()
			defer out.Close()
			// Do not leave a test worker blocked in an output pipe on timeout.
			stop := context.AfterFunc(ctx, func() { _ = replies.Close(); _ = in.Close() })
			defer stop()
			s := new(rebindScript)
			if end == "eof" {
				s.block = make(chan struct{})
			}
			checks := 0
			done := make(chan error, 1)
			go func() {
				done <- manage(ctx, cancel, bufio.NewScanner(commands), out, func(context.Context) error { checks++; return nil }, s, func(ready func()) error { ready(); <-ctx.Done(); return nil })
			}()
			r := bufio.NewReader(replies)
			send := func(line string) {
				t.Helper()
				if _, err := io.WriteString(in, line+"\n"); err != nil {
					t.Fatal(err)
				}
			}
			check := func(line, want string) {
				t.Helper()
				if line != "" {
					send(line)
				}
				got, err := r.ReadString('\n')
				if err != nil || got != want+"\n" {
					t.Fatalf("reply to %q was %q, %v", line, got, err)
				}
			}
			const prepare = "prepare en2 9 2001:db8::1"
			const reject = "continuity-rejected-v1"
			check("", "continuity-ready-v2")
			check("check", "continuity-ready-v2")
			switch end {
			case "normal":
				for _, line := range []string{"commit", "prepare  en2 9 2001:db8::1", "prepare en2 0 2001:db8::1", "prepare en2 09 2001:db8::1", "prepare en2 +9 2001:db8::1", "prepare en2 9 ::1 extra", "prepare en2 9 192.0.2.8"} {
					check(line, reject)
				}
				check(prepare, "continuity-prepared-v1")
				check("abort", "continuity-aborted-v1")
				check("commit", reject)
				check(prepare, "continuity-prepared-v1")
				check("prepare en2 x ::1", reject)
				check("commit", reject)
				check(prepare, "continuity-prepared-v1")
				check("commit", "continuity-committed-v1")
				check("check", "continuity-ready-v2")
				in.Close()
			case "eof":
				send(prepare)
				select {
				case <-s.block:
				case <-ctx.Done():
					t.Fatal("no preparation")
				}
				in.Close()
			case "unknown":
				send("command")
			case "oversized":
				send("prepare en0 1 " + string(make([]byte, 100)))
			}
			select {
			case err := <-done:
				if ctx.Err() != context.Canceled {
					t.Fatalf("core outlived parent: %v", ctx.Err())
				}
				if end == "normal" && (err != nil || checks != 3 || s.prepares != 4 || s.commits != 1 || s.aborts != 2 || s.prepared) {
					t.Fatalf("core error %v, checks=%d, changes=%+v", err, checks, s)
				}
				if end != "normal" && (s.commits != 0 || s.prepared) {
					t.Fatalf("committed on %v", end)
				}
			case <-time.After(4 * time.Second):
				t.Fatal("controller did not exit")
			}
		})
	}
}
