package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"
	"testing/synctest"
	"time"
)

// Block one original while the timer and other senders use the same transport.
type heldOriginal struct {
	retrySide
	kind    byte
	id      uint32
	release chan error
}

func (s *heldOriginal) SendDatagram(b []byte) error {
	if b[0] == s.kind && binary.BigEndian.Uint32(b[1:]) == s.id {
		if err := <-s.release; err != nil {
			return err
		}
	}
	return s.retrySide.SendDatagram(b)
}

func TestUDPRetryTailAfterSubmission(t *testing.T) {
	for _, kind := range []string{"blocked", "fragment", "reordered", "wrap", "expired", "prior_timer", "failed", "failed_after_success", "cancel"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				s := &heldOriginal{kind: retryData, id: 1, release: make(chan error, 1)}
				defer close(s.release)
				r := newRetryPeer()
				if kind == "wrap" {
					s.id = ^uint32(0)
					r.cache.last = s.id - 1
				}
				s.tx = packetSender{stream: s, retry: r}
				s.rx.retry = r
				go r.run(ctx, &s.tx)
				p := append(udpHeader(nil, testTarget), 42)
				send := func() {
					t.Helper()
					if err := s.tx.send(p); err != nil {
						t.Fatal(err)
					}
					s.take(t, 1)
				}
				if kind == "prior_timer" || kind == "failed_after_success" {
					s.id = 2
					send()
					time.Sleep(retryQuiet - time.Millisecond)
				}
				if kind == "fragment" {
					s.kind = 2 // Hold the second half of the first split.
					p = append(p, make([]byte, 1200)...)
				}
				done := make(chan error, 1)
				go func() { done <- s.tx.send(p) }()
				synctest.Wait()
				if kind == "fragment" && s.take(t, 1)[0][0] != 1 {
					t.Fatal("missing first fragment")
				}
				want := s.id
				if kind == "reordered" {
					send()
					send()
					want = 3
				}
				if kind == "wrap" {
					send()
					want = 0 // ID zero finished before the held maximum.
				}
				// Reverse-direction gap detection must still work.
				s.feed(t, append(retryFrame(retryData, 2), p...))
				time.Sleep(retryReorder)
				if q := s.take(t, 1)[0]; !bytes.Equal(q, retryMask(2, 2)) {
					t.Fatalf("wrong feedback %x", q)
				}
				time.Sleep(2 * retryQuiet)
				s.take(t, 0)
				var failure error
				switch kind {
				case "expired":
					time.Sleep(retryLifetime)
					s.take(t, 0)
					want = 0
				case "cancel":
					cancel()
					synctest.Wait()
					want = 0
				case "failed", "failed_after_success":
					failure = io.ErrClosedPipe
					want--
				}
				s.release <- failure
				if err := <-done; err != failure {
					t.Fatalf("send returned %v, want %v", err, failure)
				}
				if failure == nil {
					s.take(t, 1)
				}
				time.Sleep(retryQuiet - time.Millisecond)
				s.take(t, 0)
				time.Sleep(time.Millisecond)
				if want != 0 || kind == "wrap" {
					if got := s.take(t, 1)[0]; !bytes.Equal(got, retryFrame(retryEnd, want)) {
						t.Fatalf("tail %x, want ID %d", got, want)
					}
				}
				time.Sleep(retryLifetime)
				s.take(t, 0)
			})
		})
	}
}
