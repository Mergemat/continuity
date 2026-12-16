package relay

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Only IPv4 works. Interrupt its first recovery attempt either during
// the handshake or after the gateway has accepted the resume CONNECT.
func TestUDPRecoveryInterruptedAlternate(t *testing.T) {
	for _, stage := range []string{"failed-dial", "silent-dial", "lost-response", "cancel-flow"} {
		t.Run(stage, func(t *testing.T) {
			l, p, cfg, _ := startLab(t, "v6", 1)
			l.v6.mute.Store(true)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			old, err := p.open(ctx, cfg, l.client.AlternateRemote, "new", 0, "")
			if err != nil {
				t.Fatal(err)
			}
			defer old.close(false)
			session := l.session()
			wantEpoch := uint64(1)
			if stage != "lost-response" {
				old.conn.CloseWithError(0, "")
				l.v4.mute.Store(true)
			} else {
				l.v4.dropReplies.Store(true)
				wantEpoch = 2
			}
			start := time.Now()
			done := make(chan struct{})
			var next *udpLink
			var unreachable *udpTransport
			go func() {
				defer close(done)
				next, err = p.openSession(ctx, l.client, old, nil)
			}()
			for {
				if stage != "lost-response" {
					p.mu.Lock()
					path := p.paths[old.remote]
					fresh := path != nil && path != old.path && path.waiters > 0
					if fresh {
						unreachable = p.paths[l.client.Remote]
						switch stage {
						case "failed-dial":
							path.cancelDial()
						case "cancel-flow":
							cancel()
						}
					}
					p.mu.Unlock()
					if fresh {
						// Check the stagger at the first alternate attempt, before
						// waiting for the injected outage and its adaptive timeout.
						if unreachable == nil || time.Since(start) > time.Second {
							t.Fatal("did not race the alternate against the unreachable family")
						}
						// In the silent case only the pool can end the dial.
						<-path.ready
						l.v4.mute.Store(false)
						if path.err == nil {
							t.Fatal("handshake unexpectedly succeeded")
						}
						break
					}
				} else if l.epoch() == 1 {
					if time.Since(start) > time.Second {
						t.Fatal("waited for the unreachable family before resuming")
					}
					old.conn.CloseWithError(0, "")
					l.v4.dropReplies.Store(false)
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("fault injection timed out")
				case <-done:
					t.Fatal("recovery ended before fault", err)
				case <-time.After(time.Millisecond):
				}
			}
			<-done
			elapsed := time.Since(start)
			if stage == "cancel-flow" {
				p.mu.Lock()
				pending := len(p.paths)
				p.mu.Unlock()
				if !errors.Is(err, context.Canceled) || next != nil || pending != 0 || l.epoch() != 0 {
					t.Fatal("canceled recovery left a dial or advanced the session", err)
				}
				return
			}
			t.Logf("recovery after %s took %s", stage, elapsed)
			if err != nil {
				t.Fatal(err)
			}
			defer next.close(false)
			if unreachable != nil {
				// The 3s dial must have been canceled by the pool. Wall time
				// includes the previous link's RTT-based probe budget and any
				// retransmission after restoring the alternate.
				select {
				case <-unreachable.ready:
					if !errors.Is(unreachable.err, context.Canceled) {
						t.Fatal("unreachable dial was not canceled", unreachable.err)
					}
				case <-ctx.Done():
					t.Fatal("unreachable dial outlived recovery")
				}
			}
			if next.remote != old.remote || next.conn == old.conn || next.handle != old.handle ||
				next.epoch != wantEpoch || l.epoch() != wantEpoch || l.session() != session {
				t.Fatal("recovery lost the admitted session or advanced the wrong epoch")
			}
		})
	}
}
