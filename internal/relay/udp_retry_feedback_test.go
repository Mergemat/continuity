package relay

import (
	"bytes"
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// Hold one transport write without blocking the opposite direction's feedback.
type blockedReplay struct {
	retrySide
	release  chan error
	attempts int
}

func (s *blockedReplay) SendDatagram(b []byte) error {
	if b[0] == retryRepeat {
		s.attempts++
		if s.attempts == 1 {
			if err := <-s.release; err != nil {
				return err
			}
		}
	}
	return s.retrySide.SendDatagram(b)
}

func TestUDPRetryFeedbackDuringReplay(t *testing.T) {
	for _, name := range []string{"resume", "expire", "cancel"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				s := &blockedReplay{release: make(chan error, 1)}
				defer close(s.release)
				defer cancel()
				r := newRetryPeer()
				s.tx = packetSender{stream: s, retry: r}
				s.rx.retry = r
				done := make(chan struct{})
				go func() { defer close(done); r.run(ctx, &s.tx) }()

				p := append(udpHeader(nil, testTarget), 42)
				for range 2 {
					if err := s.tx.send(p); err != nil {
						t.Fatal(err)
					}
				}
				s.take(t, 2)
				s.feed(t, retryMask(2, 3))
				synctest.Wait()
				if s.attempts != 1 {
					t.Fatal("first repeat did not block")
				}
				s.feed(t, retryMask(2, 3)) // queued duplicate
				data := func(id uint32) []byte { return append(retryFrame(retryData, id), p...) }
				s.feed(t, data(1), data(3))
				time.Sleep(retryReorder - time.Millisecond)
				s.take(t, 0)
				time.Sleep(time.Millisecond)
				if got := s.take(t, 1)[0]; !bytes.Equal(got, retryMask(3, 2)) {
					t.Fatalf("wrong gap request %x", got)
				}

				if name == "cancel" {
					cancel()
					synctest.Wait()
					select {
					case <-done:
						t.Fatal("peer returned with a transport write still in progress")
					default:
					}
					s.release <- context.Canceled
					<-done
					time.Sleep(retryQuiet)
					s.take(t, 0)
					if s.attempts != 1 || r.repeats.Load() != 0 || s.tx.send(p) != context.Canceled {
						t.Fatal("replay continued or cache remained active after cancellation")
					}
					return
				}

				// The requested gap stays eligible after leaving the 64-bit window.
				for id := uint32(4); id <= 80; id++ {
					time.Sleep(time.Millisecond)
					s.feed(t, data(id))
				}
				if got := s.take(t, 1)[0]; !bytes.Equal(got, retryFrame(retryEnd, 2)) {
					t.Fatalf("wrong tail %x", got)
				}
				repeat := append(retryFrame(retryRepeat, 2), p...)
				s.feed(t, repeat, repeat, data(2))
				if len(s.got) != 80 || r.recovered.Load() != 1 || r.asked.Load() != 1 {
					t.Fatal("lost or duplicated reverse-direction recovery")
				}
				want := 2
				if name == "expire" {
					// The in-flight write owns its copy. The next ID ages out.
					time.Sleep(retryLifetime)
					synctest.Wait()
					want = 1
				}
				s.release <- nil
				for i, got := range s.take(t, want) {
					if !bytes.Equal(got, append(retryFrame(retryRepeat, uint32(i+1)), p...)) {
						t.Fatalf("wrong replay %x", got)
					}
				}
				cancel()
				<-done
			})
		})
	}
}
