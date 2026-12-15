package relay

import (
	"context"
	"encoding/binary"
	"math/bits"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Mergemat/continuity/internal/ports"
)

// Each direction delivers independent datagrams immediately. A small
// receipt identifies missing sequence numbers. It cannot request data
// from a previous attachment, a different peer, or outside the cache.
const (
	retryData byte = 10 + iota
	retryRepeat
	retryEnd
	retryRequest

	retryReorder    = 24 * time.Millisecond
	retryQuiet      = 60 * time.Millisecond
	retryMaxRequest = 8
)

type retryReceipt struct {
	high                 uint32
	seen, asked, waiting uint64
	due                  time.Time
	// The wire query spans 64 IDs. A response can arrive more than
	// 64 packets later. Keep only explicitly requested holes eligible
	// beyond that window. Retire each on delivery or slot reuse.
	pending [retrySlots]bool
}

// Bit zero names high. The initial bitmap suppresses IDs preceding 1.
// After wrap the same signed difference handles the active 64 IDs.
func (a *retryReceipt) mark(now time.Time, kind byte, id uint32) bool {
	delta := int32(id - a.high)
	if delta <= -retrySlots || kind == retryRepeat && delta > 0 {
		return false
	}
	slot := id % retrySlots
	if delta <= -64 {
		if kind == retryEnd || !a.pending[slot] {
			return false
		}
		a.pending[slot] = false
		return true
	}
	if delta > 0 {
		if delta >= retrySlots {
			clear(a.pending[:])
		} else {
			for j := uint32(1); j <= uint32(delta); j++ {
				a.pending[(a.high+j)%retrySlots] = false
			}
		}
		a.seen <<= delta
		a.asked <<= delta
		a.waiting <<= delta
		a.high = id
		delta = 0
	}
	if kind != retryEnd {
		bit := uint64(1) << -delta
		if a.seen&bit != 0 || kind == retryRepeat && a.asked&bit == 0 {
			return false
		}
		a.seen |= bit
		a.pending[slot] = false
	}
	a.arm(now)
	return kind != retryEnd
}

func (a *retryReceipt) arm(now time.Time) {
	gaps := ^(a.seen | a.asked)
	a.waiting &= gaps
	if a.waiting == 0 {
		a.waiting = gaps
		a.due = time.Time{}
		if gaps != 0 {
			a.due = now.Add(retryReorder)
		}
	}
}

type retryQuery struct {
	high    uint32
	missing uint64
}

func (a *retryReceipt) request(now time.Time) retryQuery {
	if a.due.IsZero() || now.Before(a.due) {
		return retryQuery{}
	}
	// Prefer older holes before they slide out. Newer gaps still get
	// a complete reordering interval before they trigger feedback.
	q := retryQuery{high: a.high}
	for range retryMaxRequest {
		if a.waiting == 0 {
			break
		}
		bit := uint64(1) << (bits.Len64(a.waiting) - 1)
		q.missing |= bit
		a.pending[(q.high-uint32(bits.TrailingZeros64(bit)))%retrySlots] = true
		a.waiting &^= bit
	}
	a.asked |= q.missing
	a.waiting = 0
	a.arm(now)
	return q
}

type retryPeer struct {
	cache       retryCache
	mu          sync.Mutex
	rx          retryReceipt
	tail, prune time.Time
	sending     int
	tailID      uint32
	tailPending bool
	ended       bool
	changed     chan struct{}
	queries     chan retryQuery

	asked, repeats, recovered, overhead atomic.Uint64
}

func newRetryPeer() *retryPeer {
	return &retryPeer{rx: retryReceipt{seen: ^uint64(0)}, changed: make(chan struct{}, 1), queries: make(chan retryQuery, 4)}
}

var retryBuffers = sync.Pool{New: func() any { return new([maxPacket + 5]byte) }}

func putRetryBuffer(b *[maxPacket + 5]byte) { clear(b[:]); retryBuffers.Put(b) }

func (r *retryPeer) signal() {
	select {
	case r.changed <- struct{}{}:
	default:
	}
}

func (r *retryPeer) send(s *packetSender, p []byte) error {
	now := time.Now()
	r.mu.Lock()
	if r.ended {
		r.mu.Unlock()
		return context.Canceled
	}
	id := r.cache.remember(now, p)
	r.sending++
	wake := r.prune.IsZero()
	if wake {
		r.prune = now.Add(retryLifetime)
	}
	r.mu.Unlock()
	if wake {
		r.signal()
	}
	b := retryBuffers.Get().(*[maxPacket + 5]byte)
	defer putRetryBuffer(b)
	b[0] = retryData
	binary.BigEndian.PutUint32(b[1:], id)
	copy(b[5:], p)
	r.overhead.Add(5)
	err := s.raw(b[:5+len(p)])

	// The transport can block longer than retryQuiet. Count both halves
	// as one submission, and keep the newest successful ID even if peer
	// sockets finish in a different order from sequence assignment.
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sending--
	if r.ended {
		return err
	}
	if err == nil && (!r.tailPending || int32(id-r.tailID) > 0) {
		r.tailID, r.tailPending = id, true
	}
	if r.sending == 0 && r.tailPending {
		wake := r.tail.IsZero()
		r.tail = time.Now().Add(retryQuiet)
		if wake {
			r.signal()
		}
	}
	return err
}

// Invalid data must never advance the deduplication window or trigger
// a response. Control packets do not reach the destination or renew it.
func (r *retryPeer) receive(now time.Time, b []byte, extra ports.Set, deliver func(netip.AddrPort, []byte, []byte)) {
	if len(b) < 5 {
		return
	}
	kind, id := b[0], binary.BigEndian.Uint32(b[1:])
	var addr netip.AddrPort
	var data []byte
	switch kind {
	case retryData, retryRepeat:
		var ok bool
		addr, data, ok = parseGrantedUDP(b[5:], extra)
		if !ok {
			return
		}
	case retryEnd:
		if len(b) != 5 {
			return
		}
	case retryRequest:
		if len(b) != 13 {
			return
		}
		mask := binary.BigEndian.Uint64(b[5:])
		if mask == 0 || bits.OnesCount64(mask) > retryMaxRequest {
			return
		}
		select {
		case r.queries <- retryQuery{id, mask}:
		default:
		}
		return
	default:
		return
	}
	r.mu.Lock()
	before := r.rx.due
	accepted := !r.ended && r.rx.mark(now, kind, id)
	wake := before.IsZero() && !r.rx.due.IsZero()
	r.mu.Unlock()
	if wake {
		r.signal()
	}
	if accepted {
		if kind == retryRepeat {
			r.recovered.Add(1)
		}
		deliver(addr, b[5:], data)
	}
}

func (r *retryPeer) answer(ctx context.Context, s *packetSender, q retryQuery) {
	b := retryBuffers.Get().(*[maxPacket + 5]byte)
	defer putRetryBuffer(b)
	b[0] = retryRepeat
	for q.missing != 0 && ctx.Err() == nil {
		id := q.high - uint32(bits.Len64(q.missing)-1)
		q.missing &^= uint64(1) << (q.high - id)
		if n := r.cache.take(time.Now(), id, b[5:]); n > 0 && ctx.Err() == nil {
			binary.BigEndian.PutUint32(b[1:], id)
			if s.raw(b[:5+n]) == nil {
				r.repeats.Add(1)
				r.overhead.Add(uint64(5 + n))
			}
		}
	}
}

func (r *retryPeer) due(now time.Time) (retryQuery, uint32, bool, time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	q := r.rx.request(now)
	tail := !r.tail.IsZero() && !r.tail.After(now)
	var last uint32
	if tail || !r.prune.IsZero() && !r.prune.After(now) {
		_, live := r.cache.prune(now)
		if tail {
			// If an earlier timer fired during a send, its completion
			// will start a fresh quiet interval and wake the worker.
			r.tail = time.Time{}
			tail = r.sending == 0
			if tail {
				last, r.tailPending = r.tailID, false
			}
		}
		tail = tail && live
		switch {
		case !live:
			r.prune = time.Time{}
		case !r.prune.After(now):
			r.prune = now.Add(retryLifetime / 4)
		}
	}
	next := r.rx.due
	for _, when := range []time.Time{r.tail, r.prune} {
		if !when.IsZero() && (next.IsZero() || when.Before(next)) {
			next = when
		}
	}
	return q, last, tail, next
}

func (r *retryPeer) close() {
	r.mu.Lock()
	r.ended = true
	r.cache.clear()
	r.mu.Unlock()
}

// A slow replay must not keep a reverse-direction gap waiting until
// it leaves the receipt window. One worker drains the bounded queue,
// using its own copy of each payload while the timer can prune the cache.
func (r *retryPeer) run(ctx context.Context, s *packetSender) {
	var replay sync.WaitGroup
	replay.Go(func() {
		for ctx.Err() == nil {
			select {
			case <-ctx.Done():
				return
			case q := <-r.queries:
				r.answer(ctx, s, q)
			}
		}
	})
	defer replay.Wait()
	defer r.close()

	timer := time.NewTimer(retryLifetime)
	defer timer.Stop()
	var b [13]byte
	for ctx.Err() == nil {
		q, last, tail, next := r.due(time.Now())
		if q.missing != 0 && ctx.Err() == nil {
			b[0] = retryRequest
			binary.BigEndian.PutUint32(b[1:], q.high)
			binary.BigEndian.PutUint64(b[5:], q.missing)
			if s.raw(b[:]) == nil {
				r.asked.Add(uint64(bits.OnesCount64(q.missing)))
				r.overhead.Add(13)
			}
		}
		if tail && ctx.Err() == nil {
			b[0] = retryEnd
			binary.BigEndian.PutUint32(b[1:], last)
			if s.raw(b[:5]) == nil {
				r.overhead.Add(5)
			}
		}
		var tick <-chan time.Time
		if !next.IsZero() {
			timer.Reset(time.Until(next))
			tick = timer.C
		} else {
			timer.Stop()
		}
		select {
		case <-ctx.Done():
			return
		case <-r.changed:
		case <-tick:
		}
	}
}
