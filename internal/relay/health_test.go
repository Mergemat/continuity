package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// Neither case starts a new stream until the failed path has been retired.
// In particular a download may have no further local writes to start a check.
func TestEstablishedPathOutage(t *testing.T) {
	t.Parallel()
	for _, udp := range []bool{false, true} {
		name := "download"
		if udp {
			name = "datagrams"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := &silentListener{Listener: listenTest(t)}
			var dial dialFunc
			var origin net.Conn
			if !udp {
				a, b := net.Pipe()
				defer a.Close()
				defer b.Close()
				origin = b
				var started atomic.Bool
				dial = func(ctx context.Context, dst netip.AddrPort, packet bool) (io.ReadWriteCloser, error) {
					if started.CompareAndSwap(false, true) {
						return pipe{a}, nil
					}
					return echoDial(ctx, dst, packet)
				}
			}
			f := fixtureOn(t, l, 8, dial)
			f.check(t)
			path := f.client.flow.live
			c := startFlow(t.Context(), f.client, udp)
			defer c.Close()
			if udp {
				if err := roundTrip(c, 1024); err != nil {
					t.Fatal(err)
				}
			} else {
				origin.SetWriteDeadline(time.Now().Add(5 * time.Second))
				chunk := bytes.Repeat([]byte("abc"), 1024)
				if _, err := origin.Write(chunk); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(chunk))
				if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(chunk, got) {
					t.Fatal("missing first chunk", err)
				}
			}
			c.SetDeadline(time.Now().Add(20 * time.Second))
			l.drop.Store(true)
			start := time.Now()
			// A one-way stream must not keep moving the deadline with each write.
			if udp {
				go func() {
					ticker := time.NewTicker(200 * time.Millisecond)
					defer ticker.Stop()
					for {
						select {
						case <-t.Context().Done():
							return
						case <-ticker.C:
							if _, err := c.Write([]byte("next")); err != nil {
								return
							}
						}
					}
				}()
			} else if _, err := origin.Write([]byte("last chunk")); err != nil {
				t.Fatal(err)
			}
			_, err := c.Read(make([]byte, 1024))
			elapsed := time.Since(start)
			if err == nil || path.h.Err() == nil || elapsed < 14*time.Second || elapsed > 19*time.Second {
				t.Fatalf("read %v, path %v after %v", err, path.h.Err(), elapsed)
			}
			l.drop.Store(false)
			fresh := startFlow(t.Context(), f.client, udp)
			defer fresh.Close()
			if err := roundTrip(fresh, 512); err != nil {
				t.Fatal(err)
			}
			if f.handshakes.Load() != 2 || f.dials.Load() != 2 {
				t.Fatal("connection churn or replay")
			}
		})
	}
}

func TestHealthyQuietPath(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 8, nil)
	f.check(t)
	path := f.client.flow.live
	c := startFlow(t.Context(), f.client, false)
	defer c.Close()
	c.SetDeadline(time.Now().Add(14 * time.Second))
	if err := roundTrip(c, 128); err != nil {
		t.Fatal(err)
	}
	path.grantRTT.Store(0)
	deadline := time.Now().Add(6 * time.Second)
	for {
		path.mu.Lock()
		idle := path.quiet == nil && path.probe == nil
		path.mu.Unlock()
		if idle && path.grantRTT.Load() != 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no successful one-shot check")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Do not keep the radio awake on idle, long-lived streams.
	path.grantRTT.Store(0)
	time.Sleep(3500 * time.Millisecond)
	if path.grantRTT.Load() != 0 {
		t.Fatal("sent another check without traffic")
	}
	if err := roundTrip(c, 64); err != nil {
		t.Fatal(err)
	}
	if f.handshakes.Load() != 1 || f.dials.Load() != 1 {
		t.Fatal("replaced a healthy connection")
	}
	path.mu.Lock()
	armed := path.quiet != nil
	path.mu.Unlock()
	if !armed {
		t.Fatal("new traffic did not arm a check")
	}
}

func TestProbeDemand(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &flowProbe{established: true, cancel: cancel, pending: map[*http.Request]struct{}{req: {}}}
	path := &flowPathConn{probe: p}
	path.serving.Store(2)
	path.leaveStream()
	if !p.established || ctx.Err() != nil {
		t.Fatal("cancelled another stream's check")
	}
	path.leaveStream()
	if p.established || ctx.Err() != nil {
		t.Fatal("lost pending OPEN")
	}
	delete(p.pending, req)
	path.cancelUnusedProbe()
	if !errors.Is(ctx.Err(), context.Canceled) || path.probe != nil {
		t.Fatal("leaked an abandoned probe")
	}
	// A response on any stream while the check was running proves that
	// an earlier timeout no longer describes this path.
	path.serving.Store(1)
	p.established = true
	path.probe = p
	path.lastReply = time.Now()
	if path.finishProbe(p, true) {
		t.Fatal("retired a path after fresh incoming data")
	}
}

func TestCancelLastStreamDuringCheck(t *testing.T) {
	t.Parallel()
	l := &silentListener{Listener: listenTest(t)}
	f := fixtureOn(t, l, 4, nil)
	f.check(t)
	path := f.client.flow.live
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := startFlow(ctx, f.client, false)
	defer c.Close()
	if err := roundTrip(c, 128); err != nil {
		t.Fatal(err)
	}
	resume := make(chan struct{})
	l.pause.Store(&resume)
	defer close(resume)
	deadline := time.Now().Add(6 * time.Second)
	for {
		path.mu.Lock()
		checking := path.probe != nil && path.probe.established
		path.mu.Unlock()
		if checking {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("probe never started")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	for {
		path.mu.Lock()
		stopped := path.probe == nil && path.quiet == nil && path.serving.Load() == 0
		path.mu.Unlock()
		if stopped {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("probe outlived last stream")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if path.h.Err() != nil {
		t.Fatal("cancelled path instead of the check")
	}
}
