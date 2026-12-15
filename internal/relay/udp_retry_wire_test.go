package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mergemat/continuity/internal/ports"
)

// Drive the real worker and packet codec. Drain each direction explicitly
// so loss, duplication and arrival order are independent of scheduling.
type retrySide struct {
	limitedPath
	mu  sync.Mutex
	tx  packetSender
	rx  assembler
	got [][]byte
}

func newRetrySide(ctx context.Context) *retrySide {
	s := new(retrySide)
	s.tx.stream = s
	s.tx.retry = newRetryPeer()
	s.rx.retry = s.tx.retry
	go s.tx.retry.run(ctx, &s.tx)
	return s
}

func (s *retrySide) SendDatagram(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.limitedPath.SendDatagram(b)
}

func (s *retrySide) take(t *testing.T, n int) [][]byte {
	t.Helper()
	synctest.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.packets
	s.packets = nil
	if len(p) != n {
		t.Fatalf("got %d wire frames, want %d", len(p), n)
	}
	return p
}

func (s *retrySide) feed(t *testing.T, frames ...[]byte) {
	t.Helper()
	s.rx.receivePackets(t.Context(), &repairWire{packets: frames}, ports.Set{}, func(dst netip.AddrPort, p, data []byte) {
		if !bytes.Equal(p, append(udpHeader(nil, dst), data...)) {
			t.Fatal("address or payload mismatch")
		}
		s.got = append(s.got, bytes.Clone(p))
	})
}

func (s *retrySide) check(t *testing.T, want ...[]byte) {
	t.Helper()
	if !slices.EqualFunc(s.got, want, bytes.Equal) {
		t.Fatalf("wrong packet contents or delivery order, got %d deliveries, want %d", len(s.got), len(want))
	}
}

func retryFrame(kind byte, id uint32) []byte {
	return binary.BigEndian.AppendUint32([]byte{kind}, id)
}

func retryMask(high uint32, mask uint64) []byte {
	return binary.BigEndian.AppendUint64(retryFrame(retryRequest, high), mask)
}

func TestUDPRetryWire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a, b := newRetrySide(ctx), newRetrySide(ctx)
		var p [7][]byte
		for i := 1; i <= 6; i++ {
			p[i] = append(udpHeader(nil, testTarget), byte(i))
			if err := a.tx.send(p[i]); err != nil {
				t.Fatal(err)
			}
		}
		wire := a.take(t, 6)
		// Deliver 5 immediately ahead of the holes. 2 is reordered, 4
		// is missing, and loss of 6 is visible only after the quiet timer.
		b.feed(t, wire[4], wire[4], wire[2], wire[0], append(retryFrame(retryRepeat, 4), p[4]...))
		b.check(t, p[5], p[3], p[1])
		time.Sleep(retryReorder - time.Millisecond)
		b.feed(t, wire[1])
		b.take(t, 0)
		time.Sleep(time.Millisecond)
		query := b.take(t, 1)[0]
		if !bytes.Equal(query, retryMask(5, 2)) {
			t.Fatalf("wrong gap request %x", query)
		}
		a.feed(t, query, query)
		replay := a.take(t, 1)[0]
		if !bytes.Equal(replay, append(retryFrame(retryRepeat, 4), p[4]...)) {
			t.Fatal("wrong replay")
		}
		b.feed(t, replay, replay, wire[3])
		b.check(t, p[5], p[3], p[1], p[2], p[4])

		time.Sleep(retryQuiet - retryReorder)
		end := a.take(t, 1)[0]
		if !bytes.Equal(end, retryFrame(retryEnd, 6)) {
			t.Fatal("wrong final sequence")
		}
		b.feed(t, end, end)
		time.Sleep(retryReorder)
		query = b.take(t, 1)[0]
		if !bytes.Equal(query, retryMask(6, 1)) {
			t.Fatalf("wrong tail request %x", query)
		}
		a.feed(t, query)
		b.feed(t, a.take(t, 1)[0], wire[5], end)
		time.Sleep(retryLifetime)
		a.take(t, 0)
		b.take(t, 0)
		a.check(t)
		b.check(t, p[5], p[3], p[1], p[2], p[4], p[6])
		if b.tx.retry.asked.Load() != 2 || a.tx.retry.repeats.Load() != 2 || b.tx.retry.recovered.Load() != 2 {
			t.Fatal("incorrect retry accounting")
		}
	})
}

func TestUDPRetryFragments(t *testing.T) {
	for lost := range 2 {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			a, b := newRetrySide(ctx), newRetrySide(ctx)
			p := append(udpHeader(nil, netip.MustParseAddrPort("[2606:4700:4700::1111]:443")), make([]byte, maxPayload)...)
			for i := 22; i < len(p); i++ {
				p[i] = byte(i)
			}
			if err := a.tx.send(p); err != nil {
				t.Fatal(err)
			}
			orig := a.take(t, 2)
			b.feed(t, orig[1-lost])
			time.Sleep(retryQuiet)
			b.feed(t, a.take(t, 1)[0])
			time.Sleep(retryReorder)
			a.feed(t, b.take(t, 1)[0])
			replay := a.take(t, 2)
			if bytes.Equal(orig[0][1:5], replay[0][1:5]) || replay[0][5] != retryRepeat {
				t.Fatal("replay reused original fragment ID or kind")
			}
			b.feed(t, replay[lost], replay[lost])
			b.check(t)
			b.feed(t, replay[1-lost], orig[lost], replay[1], replay[0])
			b.check(t, p)
			if b.tx.retry.recovered.Load() != 1 || b.rx.joined != 3 {
				t.Fatal("missing reassembly or duplicate delivery")
			}
		})
	}
}

func TestUDPRetryReject(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		s := newRetrySide(ctx)
		p := append(udpHeader(nil, testTarget), 1)
		denied := append(udpHeader(nil, netip.MustParseAddrPort("127.0.0.1:443")), 1)
		if err := s.tx.send(p); err != nil {
			t.Fatal(err)
		}
		valid := s.take(t, 1)[0]
		// Never let rejected input shift the receive window, fabricate a
		// gap or spend the only cached copy.
		s.feed(t, nil, []byte{retryRequest}, p,
			append(retryFrame(255, 99), p...),
			append(retryFrame(retryData, 99), denied...),
			append(retryFrame(retryData, 99), p[:10]...),
			append(retryFrame(retryRepeat, 99), p...),
			append(retryFrame(retryEnd, 99), 0),
			retryMask(1, 0), retryMask(1, 0x1ff), retryMask(1, 1)[:12], append(retryMask(1, 1), 1))
		s.feed(t, valid)
		s.check(t, p)
		time.Sleep(retryReorder)
		s.take(t, 0)
		s.feed(t, retryMask(1, 1), retryMask(1, 1))
		if !bytes.Equal(s.take(t, 1)[0], append(retryFrame(retryRepeat, 1), p...)) {
			t.Fatal("malformed request consumed cache entry")
		}
	})
}

func TestUDPRetryWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a, b := newRetrySide(ctx), newRetrySide(ctx)
		var p [][]byte
		for i := 1; i <= 65; i++ {
			packet := append(udpHeader(nil, testTarget), byte(i))
			p = append(p, packet)
			if err := a.tx.send(packet); err != nil {
				t.Fatal(err)
			}
		}
		wire := a.take(t, 65)
		// Only IDs 2..65 are in the window. Drop 2..11. The oldest eight
		// holes must be queried first, independently of a lost replay.
		b.feed(t, wire[11:]...)
		b.feed(t, wire[0])
		b.check(t, p[11:]...)
		time.Sleep(retryReorder)
		q := b.take(t, 1)[0]
		if !bytes.Equal(q, retryMask(65, 0xff<<56)) {
			t.Fatalf("wrong first mask %x", q)
		}
		a.feed(t, q, q)
		first := a.take(t, 8)
		b.feed(t, first[1:]...)
		time.Sleep(retryReorder)
		q = b.take(t, 1)[0]
		if !bytes.Equal(q, retryMask(65, 3<<54)) {
			t.Fatalf("wrong second mask %x", q)
		}
		a.feed(t, q)
		b.feed(t, a.take(t, 2)...)
		time.Sleep(retryLifetime)
		b.take(t, 0)
		a.take(t, 1) // tail marker
		a.feed(t, retryMask(65, 1))
		a.take(t, 0)
		b.check(t, append(slices.Clone(p[11:]), p[2:11]...)...)
		if a.tx.retry.repeats.Load() != 10 || b.tx.retry.asked.Load() != 10 || b.tx.retry.recovered.Load() != 9 {
			t.Fatal("retry budget exceeded")
		}
	})
}

func TestUDPRetryDelayedFeedback(t *testing.T) {
	now := time.Now()
	for _, base := range []uint32{0, ^uint32(0) - 40} {
		for _, repeatFirst := range []bool{false, true} {
			a := retryReceipt{seen: ^uint64(0), high: base}
			if !a.mark(now, retryData, base+3) {
				t.Fatal("first data")
			}
			q := a.request(now.Add(retryReorder))
			if q.high != base+3 || q.missing != 6 {
				t.Fatal("unexpected holes", q)
			}
			for i := uint32(4); i <= 140; i++ {
				if !a.mark(now, retryData, base+i) {
					t.Fatal("lost an intact original")
				}
			}
			if a.mark(now, retryRepeat, base+3) || a.mark(now, retryData, base+12) {
				t.Fatal("accepted duplicate outside query window")
			}
			first, second := byte(retryData), byte(retryRepeat)
			if repeatFirst {
				first, second = second, first
			}
			if !a.mark(now, first, base+1) || a.mark(now, second, base+1) || a.mark(now, first, base+1) {
				t.Fatal("late delivery was not unique")
			}
			a.mark(now, retryData, base+retrySlots+2)
			if a.mark(now, retryRepeat, base+2) {
				t.Fatal("accepted expired query")
			}
			// Move past the reused ID. No old ticket may grant a repeat.
			a.mark(now, retryData, base+retrySlots+102)
			if a.mark(now, retryRepeat, base+retrySlots+2) {
				t.Fatal("reused an old query")
			}
		}
	}
}
