package relay

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

// A native flow can join an existing readiness handshake just before its
// dial budget runs out. Publish the dial result only after the flow joins.
// Any subsequent handshake and CONNECT run through the real loopback pool.
func TestUDPJoinedHandshake(t *testing.T) {
	for _, kind := range []string{"single", "dual", "denied", "cancel"} {
		t.Run(kind, func(t *testing.T) {
			l, p, cfg, _ := startLab(t, "v4", 1)
			client := l.client
			// Observe the injected dial within two seconds. Once released, the
			// real QUIC exchange must fit openSession's six-second budget. A
			// shorter parent deadline can cancel the three-second redial.
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			members := []string{client.Remote}
			if kind == "dual" {
				members = append(members, client.AlternateRemote)
				l.v4.mute.Store(true)
			} else {
				client.AlternateRemote = ""
			}
			joined := make([]*udpTransport, len(members))
			p.mu.Lock()
			for i, remote := range members {
				joined[i] = &udpTransport{ready: make(chan struct{}), cancelDial: func() {}}
				p.paths[remote] = joined[i]
			}
			p.mu.Unlock()
			stats := udpStats{started: time.Now()}
			var link *udpLink
			var err error
			done := make(chan struct{})
			go func() {
				defer close(done)
				link, err = stats.open(ctx, cfg, client, p)
			}()
			observe := time.NewTimer(2 * time.Second)
			defer observe.Stop()
			for {
				p.mu.Lock()
				ready := true
				for _, path := range joined {
					ready = ready && path.waiters > 0
				}
				if ready {
					if kind == "cancel" {
						cancel()
					}
					for _, path := range joined {
						path.err = context.DeadlineExceeded
						if kind == "denied" {
							path.err = ErrDenied
						} else if kind == "cancel" {
							path.err = context.Canceled
						}
						close(path.ready)
					}
				}
				p.mu.Unlock()
				if ready {
					break
				}
				select {
				case <-done:
					t.Fatal("did not join the queued dial", err)
				case <-observe.C:
					t.Fatal("dial was not observed")
				case <-time.After(time.Millisecond):
				}
			}
			<-done
			if link != nil {
				defer link.close(false)
			}
			if kind == "denied" || kind == "cancel" {
				want := ErrDenied
				if kind == "cancel" {
					want = context.Canceled
				}
				if !errors.Is(err, want) || stats.openRetry || link != nil || l.session() != nil || l.v4.writes.Load() != 0 || l.v6.writes.Load() != 0 {
					t.Fatal("restarted a rejected or canceled flow", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("cold path failed after %v, redial=%v, cause=%q, failure=%q: %v", time.Since(stats.started), stats.openRetry, stats.retryCause, stats.setupFailure, err)
			}
			if !stats.openRetry || stats.retryCause != "timeout" || stats.setupFailure != "" || stats.initialAlternate != (kind == "dual") {
				t.Fatal("wrong recovery diagnostics")
			}
			u := l.session()
			if u == nil {
				t.Fatal("expected one session")
			}
			u.mu.Lock()
			defer u.mu.Unlock()
			if u.retried || u.epoch != 0 || u.opening == "" {
				t.Fatal("transport retry consumed a CONNECT retry")
			}
		})
	}
}

// Hold both families silent through their first real three-second QUIC dial.
// Allow only the secondary family back as its handshake expires.
func TestUDPColdDialOutage(t *testing.T) {
	if os.Getenv("UDP_RETRY_LIVE") != "1" {
		t.Skip("set UDP_RETRY_LIVE=1 for live handshake timeouts")
	}
	l, p, cfg, target := startLab(t, "v6", 1)
	l.v4.mute.Store(true)
	l.v6.mute.Store(true)
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	stats := udpStats{started: time.Now()}
	type result struct {
		link *udpLink
		err  error
	}
	done := make(chan result, 1)
	go func() { link, err := stats.open(ctx, cfg, l.client, p); done <- result{link, err} }()
	var old *udpTransport
	for old == nil {
		p.mu.Lock()
		old = p.paths[l.client.AlternateRemote]
		p.mu.Unlock()
		if ctx.Err() != nil {
			t.Fatal("alternate dial did not start")
		}
		if old == nil {
			time.Sleep(time.Millisecond)
		}
	}
	select {
	case <-ctx.Done():
		t.Fatal("initial handshake did not finish in the setup window")
	case <-old.ready:
		l.v4.mute.Store(false)
	}
	if !errors.Is(old.err, context.DeadlineExceeded) {
		t.Fatal("expected first QUIC dial to time out", old.err)
	}
	r := <-done
	if r.err != nil {
		t.Fatal("cold-start timeout after transport recovery", r.err)
	}
	defer r.link.close(false)
	if r.link.remote != l.client.AlternateRemote || !stats.initialAlternate || !stats.openRetry || stats.retryCause != "timeout" || l.session() == nil || ctx.Err() != nil {
		t.Fatal("cold start did not recover within original budget")
	}
	if err := r.link.sender.send(append(udpHeader(nil, testTarget), 42)); err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	if err := target.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	var packet [16]byte
	n, _, err := target.ReadFromUDP(packet[:])
	if err != nil || n != 1 || packet[0] != 42 || l.calls.Load() != 1 {
		t.Fatal("first packet after redial", n, err)
	}
	t.Log("restored after", stats.setup)
}
