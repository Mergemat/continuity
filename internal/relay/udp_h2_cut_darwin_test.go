package relay

import (
	"net/http"
	"testing"
	"time"
)

// A quiet H3 session falls back to H2, then issues a CONNECT on the
// original QUIC connection. Only an H2 failure before POST can leave
// an attachment available when a publication interrupts that CONNECT.
func TestUDPManagedH2Cut(t *testing.T) {
	for _, posted := range []bool{false, true} {
		t.Run(map[bool]string{false: "failed TLS", true: "lost response"}[posted], func(t *testing.T) {
			f := newRoamFixture(t, 3, 2)
			old := f.controller.currentNative()
			next := f.prepare(2)
			// The old packet grant can have used either address. Require a
			// fresh handshake on both while keeping the candidate warm.
			for _, remote := range []string{old.config.Remote, old.config.AlternateRemote} {
				old.pool.RetirePacketH2(remote, old.pool.H2Transport(remote).(*http.Transport))
			}
			f.front.blockTCP.Store(!posted)
			f.front.silent[3].Store(true)
			h2, h3 := f.front.attempts[2].Load(), f.front.attempts[3].Load()
			f.session.mu.Lock()
			f.session.active.stop()
			f.session.mu.Unlock()
			by := time.Now().Add(2 * time.Second)
			for f.front.attempts[3].Load() == h3 {
				if time.Now().After(by) {
					t.Fatal("no second attempt")
				}
				time.Sleep(time.Millisecond)
			}
			if (f.front.attempts[2].Load() != h2) != posted {
				t.Fatal("unexpected first POST")
			}
			f.front.closed[2].Store(false)
			f.front.blockTCP.Store(false)
			if !posted {
				f.commitEpoch(next, 3)
				f.check("two actual requests")
				return
			}
			if err := f.controller.Commit(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-f.udpDone:
			case <-time.After(time.Second):
				t.Fatal("exceeded original two-attachment budget")
			}
			if f.lab.epoch() != 0 || f.lab.calls.Load() != 1 {
				t.Fatal("another attachment or target")
			}
		})
	}
}
