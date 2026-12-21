package relay

import (
	"context"
	"encoding/binary"
	"io"
	"math/bits"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/Mergemat/continuity/internal/flowwire"
)

type downloadAck struct {
	delivered, seen, history uint64
	at                       time.Time
}
type downloadSender struct {
	path   *downloadPath
	pipe   downloadPipe
	active atomic.Bool
	ready  chan struct{}
	acks   chan downloadAck
}

func newDownloadSender(pipe downloadPipe, path *downloadPath) *downloadSender {
	return &downloadSender{path: path, pipe: pipe, ready: make(chan struct{}), acks: make(chan downloadAck, 128)}
}

func (s *downloadSender) activate() {
	if s.active.CompareAndSwap(false, true) {
		close(s.ready)
	}
}

func (s *downloadSender) control(p []byte) {
	a := downloadAck{binary.BigEndian.Uint64(p), binary.BigEndian.Uint64(p[8:]), binary.BigEndian.Uint64(p[16:]), time.Now()}
	select {
	case s.acks <- a:
	default:
	}
}

type downloadSegment struct {
	data     []byte
	sent     time.Time
	received bool
	queued   bool
	repairs  int
}

// The sending goroutine owns the window. Records stay here until the Mac
// reports a contiguous write, even when a selective ACK arrived earlier.
type downloadFlight struct {
	repairReceipt   time.Time
	initial         ackBurst
	opening         time.Duration
	firstUDP        uint64
	track           deliveryTrack
	extensions      int32
	parity          *parityStripe
	link            *downloadPipe
	slots           []downloadSegment
	base, next      uint64
	repair          uint64
	outstanding     int
	confirmed       uint64
	repaired        uint64
	highestRepaired uint64
	deliveredBytes  uint64
	path            *downloadPath
	srtt, variation time.Duration
}

func (f *downloadFlight) slot(id uint64) *downloadSegment {
	return &f.slots[id%uint64(len(f.slots))]
}

// Grow the sequence ring only when a flight fills it. Move packet
// references, preserving sequence numbers and individual repair timers.
func (f *downloadFlight) room() bool {
	if f.next-f.base < uint64(len(f.slots)) {
		return true
	}
	n := max(16, len(f.slots)*2)
	if n > downloadWindow {
		// One grant retains one network window. A second grant lets
		// acknowledged records wait behind a gap without stalling the
		// sender. Both grants draw from the same per-session budget.
		if f.extensions >= 2 || f.extensions == 1 && !f.path.history || !f.path.extend() {
			return false
		}
		f.extensions++
		n = int(f.extensions) * expandedWindow
	}
	slots := make([]downloadSegment, n)
	for id := f.base; id < f.next; id++ {
		slots[id%uint64(n)] = *f.slot(id)
	}
	f.slots = slots
	return true
}

func (f *downloadFlight) releaseExtension() {
	if f.extensions > 0 {
		f.path.extensions.Add(-f.extensions)
		f.extensions = 0
		f.slots = nil
	}
}

// A single exhausted gap behind a healthy run only needs TLS on this
// stream. Confirmed later records show that the socket still delivers.
func (f *downloadFlight) isolatedGap() bool {
	if !f.path.history || f.outstanding != 1 {
		return false
	}
	// The first response can be only four records. Three receipts and
	// one lost retry justify filling this stream, not a session pause.
	if f.next == 5 && f.confirmed == 3 && f.srtt > 0 && f.slot(f.base).repairs > 0 {
		return true
	}
	if f.next-f.base < 4 || f.confirmed < 32 || f.repaired*8 >= f.confirmed {
		return false
	}
	oldest := f.slot(f.base)
	return oldest.repairs >= 3 && !oldest.received
}

// A stream may begin on TLS while the datagram socket is validated.
// The opening budget covers only the first four UDP records.
func (f *downloadFlight) shortOpening() bool {
	return f.next <= 5 || f.path.history && f.firstUDP != 0 && f.next-f.firstUDP <= 4
}

func (f *downloadFlight) timeout() time.Duration {
	if f.srtt == 0 {
		return time.Second
	}
	wait := min(3*time.Second, max(200*time.Millisecond, f.srtt+max(min(4*f.variation, 250*time.Millisecond), f.srtt/4)))
	// A short response may end before three later packets can signal a gap.
	// Try once at the measured RTT plus jitter. Keep normal backoff on loss.
	if f.path.history && f.next <= stripePrefix+1 && f.confirmed >= 3 && f.outstanding > 0 && f.outstanding <= 4 && f.slot(f.base).repairs == 0 && f.track.recoverTo == 0 {
		slack := max(15*time.Millisecond, f.srtt/4, f.variation)
		wait = min(wait, max(50*time.Millisecond, f.srtt+slack))
	}
	return wait
}

func (f *downloadFlight) push(p []byte) error {
	if f.firstUDP == 0 {
		f.firstUDP = f.next
		f.opening = f.path.openingDelay()
	}
	slot := f.slot(f.next)
	slot.data = append(slot.data[:0], make([]byte, downloadPrefix)...)
	binary.BigEndian.PutUint64(slot.data, f.next)
	slot.data = append(slot.data, p...)
	f.outstanding++
	slot.sent = time.Now()
	slot.received, slot.repairs, slot.queued = false, 0, false
	f.next++
	if err := f.link.write(slot.data); err != nil {
		return err
	}
	return f.protect(f.next-1, p)
}

// Network credit and delivery credit are distinct. A packet waiting at
// the client for an earlier TLS record no longer occupies the network,
// but it stays inside the bounded reorder window until the app accepts it.
func (f *downloadFlight) received(id uint64, elapsed time.Duration) {
	slot := f.slot(id)
	if slot.received {
		return
	}
	slot.received = true
	slot.queued = false
	f.outstanding--
	// The backoff already accounted for this flight. Applying its
	// losses to the next round would repeat the decrease and add
	// redundancy just as the link became capacity limited.
	if id < f.track.recoverTo {
		f.path.abandon(1, false)
		return
	}
	f.confirmed++
	// Receipt bitmaps can have holes that fill before the sample ends.
	// Count each original once, including late arrivals, but only inside
	// the range already offered to the current delivery sample.
	if d := &f.track; f.path.history && slot.repairs == 0 && id <= d.last && d.last-id < uint64(d.offered) {
		d.originals++
	}
	if slot.repairs > 0 {
		f.repaired++
		f.highestRepaired = max(f.highestRepaired, id)
	}
	f.path.delivered(elapsed, slot.repairs > 0)
}

// Selectively acknowledged records are already delivered or retained by
// the receiver. A fallback only has to fill gaps before the next TLS record.
func (f *downloadFlight) replayMissing(stream func(uint64, []byte) error) error {
	for ; f.base < f.next; f.base++ {
		slot := f.slot(f.base)
		if !slot.received {
			if err := stream(f.base, slot.data[downloadPrefix:]); err != nil {
				return err
			}
		}
	}
	return nil
}

func (f *downloadFlight) acknowledge(a downloadAck) {
	if a.seen >= f.next || a.delivered >= f.next {
		return
	}
	if a.seen >= f.base {
		seen := f.slot(a.seen)
		if !seen.received && seen.repairs > 0 {
			f.repairReceipt = a.at
		}
		var elapsed time.Duration
		if !seen.received && seen.repairs == 0 {
			elapsed = time.Since(seen.sent)
			if !a.at.IsZero() {
				elapsed = a.at.Sub(seen.sent)
				if f.path.history && a.seen > f.track.last {
					f.sampleTrain(a, seen.sent)
				}
				f.track.observe(f.path, a, seen.sent, f.next)
			}
			if a.seen <= earlyReceipts && !a.at.IsZero() {
				f.initial.observe(f.path, a, seen)
			}
			if f.srtt == 0 {
				f.srtt = elapsed
				f.variation = elapsed / 2
			} else {
				f.variation = (3*f.variation + (elapsed - f.srtt).Abs()) / 4
				f.srtt = (7*f.srtt + elapsed) / 8
			}
		}
		f.received(a.seen, elapsed)
		for history := a.history &^ 1; history != 0; history &= history - 1 {
			off := uint64(bits.TrailingZeros64(history))
			if off > a.seen-f.base {
				break
			}
			f.received(a.seen-off, 0)
		}
	}
	for f.base <= a.delivered {
		f.deliveredBytes += uint64(len(f.slot(f.base).data) - downloadPrefix)
		f.received(f.base, 0)
		f.base++
	}
	if f.base == f.next {
		f.releaseExtension()
	}
	// Repair a gap only after three later packets arrived. Count actual
	// acknowledgements, not the distance of a single reordered packet.
	if a.seen < f.base+3 {
		return
	}
	base, stride := stripe(a.seen, f.path.expanded)
	waitParity := f.path.lossy.Load() && f.next >= base+stride*groupWidth
	later := 0
	for id := a.seen; id >= f.base; id-- {
		slot := f.slot(id)
		if slot.received {
			later++
			continue
		}
		// Give parity a chance to arrive before issuing duplicate repairs.
		if waitParity && id >= base {
			continue
		}
		if later < 3 || slot.repairs >= 3 || slot.repairs > 0 && time.Since(slot.sent) < max(20*time.Millisecond, f.srtt+f.srtt/4) {
			continue
		}
		// Allow a short, bounded reordering interval while a later
		// batch is already on its way. Never delay a tail or a retry.
		if f.path.history && slot.repairs == 0 && f.next-a.seen > ackBatch && later < groupWidth &&
			f.slot(a.seen).sent.Sub(slot.sent) < min(f.srtt/16, 5*time.Millisecond) {
			continue
		}
		f.queueRepair(id)
	}
}

// Queue by sequence number so a large gap cannot send an unpaced burst
// or keep the earliest missing record behind a later one. Slot ownership
// remains with the sender. A late ACK cancels the queued repair for free.
func (f *downloadFlight) queueRepair(id uint64) {
	f.slot(id).queued = true
	if f.repair == 0 || id < f.repair {
		f.repair = id
	}
}

func (f *downloadFlight) nextRepair() *downloadSegment {
	if f.repair == 0 {
		return nil
	}
	for f.repair = max(f.repair, f.base); f.repair < f.next; f.repair++ {
		if slot := f.slot(f.repair); slot.queued {
			return slot
		}
	}
	f.repair = 0
	return nil
}

// A partial fill that stops at another gap cannot advance the
// cumulative ACK. Only bridge complete runs followed by a receipt.
// Larger blackouts keep the existing paced backlog recovery.
func (f *downloadFlight) bodyGap(budget int) int {
	if !f.path.history || f.base <= stripePrefix || f.outstanding > 64 ||
		f.slot(f.base).received || f.slot(f.base).repairs < 3 {
		return 0
	}
	// A reduced window or a quiet source may never produce a full
	// group beyond the gap. With a measured path and a group of past
	// confirmations, accept a full ACK batch if it also covers at
	// least as many records as are still outstanding. Keep the full
	// requirement at the path's heavy repair threshold.
	later := int(f.next-f.base) - f.outstanding
	if later < groupWidth && (f.srtt <= 0 || f.confirmed < groupWidth ||
		f.repaired*4 >= f.confirmed || later < max(ackBatch, f.outstanding)) {
		return 0
	}
	for count := 1; count <= budget; count++ {
		if f.slot(f.base + uint64(count)).received {
			return count
		}
	}
	return 0
}

// A TLS fill releases network credit without signalling UDP delivery.
// Keep the slot until the receiver acknowledges the contiguous prefix.
func (f *downloadFlight) fill(id uint64, stream func(uint64, []byte) error) error {
	slot := f.slot(id)
	if err := stream(id, slot.data[downloadPrefix:]); err != nil {
		return err
	}
	slot.received, slot.queued = true, false
	slot.sent = time.Now()
	f.outstanding--
	f.path.abandon(1, false)
	return nil
}

// When replay itself is slow, continue on TLS while one paced copy
// checks for recovery. Retain every slot until cumulative feedback
// confirms the prefix. A selective receipt alone cannot release it.
func (f *downloadFlight) drainBacklog(stream func(uint64, []byte) error, acks <-chan downloadAck) (bool, error) {
	start := time.Now()
	var probe uint64
	var sent time.Time
	for id := f.base; id < f.next && f.outstanding > 64; id++ {
		slot := f.slot(id)
		if slot.received {
			continue
		}
		now := time.Now()
		if probe == 0 && now.Sub(start) >= maxYield && slot.repairs < 3 {
			if !f.path.reserveOpeningRetry(now, f.outstanding, 1) || f.link.write(slot.data) != nil {
				return false, nil
			}
			probe, sent = id, now
		}
		if err := f.fill(id, stream); err != nil {
			return false, err
		}
		if probe == 0 {
			continue
		}
		if time.Since(sent) >= time.Second {
			return false, nil
		}
		for n := len(acks); n > 0; n-- {
			a := <-acks
			if a.seen == probe && !a.at.Before(sent) && a.delivered >= probe && a.delivered < f.next {
				f.repairReceipt = a.at
				f.acknowledge(a)
				return true, nil
			}
		}
	}
	return false, nil
}

// Measure time inside ordered writes only. A slow path can exhaust
// the queue budget over multiple small flushes, with no single stall.
type fallbackWrites struct {
	blocked time.Duration
	bytes   int
}

func (w *fallbackWrites) slowRate(n int, elapsed time.Duration) uint64 {
	w.blocked += elapsed
	w.bytes += n
	if w.blocked < maxYield && w.bytes < initialBurst {
		return 0
	}
	sample := *w
	*w = fallbackWrites{}
	if elapsed >= maxYield || sample.blocked >= maxYield && sample.bytes <= initialBurst {
		return uint64(sample.bytes) * uint64(time.Second) / uint64(sample.blocked)
	}
	return 0
}

// After a slow ordered write, compare useful delivery rather than the
// raw count of repaired packets. Sample only contiguous bytes and expire
// old progress even if the receiver keeps acknowledging later packets.
type recoveryRate struct {
	ordered, delivered uint64
	start              time.Time
	healthy            bool
}

func (r *recoveryRate) faster(now time.Time, delivered uint64) bool {
	if r.start.IsZero() {
		return false
	}
	if dt := now.Sub(r.start); dt >= maxYield {
		rate := (delivered - r.delivered) * uint64(time.Second) / uint64(dt)
		r.start, r.delivered = now, delivered
		r.healthy = rate > r.ordered
	}
	return r.healthy
}

type downloadBlock struct {
	data [flowwire.MaxPayload]byte
	n    int
	err  error
}

// Keep reading the destination independent of ACKs. A quiet upstream
// must not prevent timeout recovery of the final packet of a response.
func (s *downloadSender) copy(ctx context.Context, local io.ReadWriteCloser, w io.Writer, ctl *http.ResponseController, conn *connection) error {
	ctx, cancel := context.WithCancel(ctx)
	blocks := make(chan *downloadBlock)
	recycle := make(chan *downloadBlock, 2)
	recycle <- new(downloadBlock)
	recycle <- new(downloadBlock)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			var b *downloadBlock
			select {
			case <-ctx.Done():
				return
			case b = <-recycle:
			}
			b.n, b.err = local.Read(b.data[:flowwire.MaxPayload-downloadPrefix])
			last := b.err != nil
			select {
			case <-ctx.Done():
				return
			case blocks <- b:
			}
			if last {
				return
			}
		}
	}()
	var wire [flowwire.MaxWire]byte
	remaining := initialBurst
	stream := func(id uint64, data []byte) error {
		if len(data) > remaining && conn.queue != nil {
			if err := conn.queue.yield(ctx); err != nil {
				return err
			}
		}
		remaining = max(0, remaining-len(data))
		p := wire[flowwire.Header:]
		binary.BigEndian.PutUint64(p, id)
		copy(p[downloadPrefix:], data)
		if err := ctl.SetWriteDeadline(time.Now().Add(15 * time.Second)); err != nil {
			return err
		}
		if _, err := writeFlow(w, conn.cover, wire[:], downloadPrefix+len(data)); err != nil {
			return err
		}
		if err := ctl.Flush(); err != nil {
			return err
		}
		return ctl.SetWriteDeadline(time.Time{})
	}
	err := s.transfer(ctx, blocks, recycle, stream)
	cancel()
	if err != nil {
		local.Close()
	}
	<-done
	return err
}

func (s *downloadSender) transfer(ctx context.Context, blocks <-chan *downloadBlock, recycle chan<- *downloadBlock, stream func(uint64, []byte) error) error {
	f := downloadFlight{next: 1, base: 1, path: s.path}
	defer func() {
		s.path.abandon(f.outstanding, false)
		f.releaseExtension()
	}()
	ready := s.ready
	var acks <-chan downloadAck
	// A numbered copy sent alongside the TLS replay can establish that
	// UDP has recovered. Never wait for it or treat the TLS delivery
	// counter alone as proof. Ignore duplicate ACKs after switching.
	var probe uint64
	var bridged bool
	var bodyFills int
	// A TLS write that exhausts the queue budget can trigger a fresh
	// numbered copy. Retry once only after another stall and expiry of
	// the first receipt window. Never cycle after successful recovery.
	var watchFallback, slowWrite bool
	var writes fallbackWrites
	var rate recoveryRate
	var attempts int
	var until, recoveredUntil, openingDeadline time.Time
	feedback := func(a downloadAck) {
		if probe != 0 {
			if !a.at.Before(until) || !time.Now().Before(until) {
				acks = nil
				probe = 0
			} else if a.seen == probe {
				recoveredUntil = a.at.Add(time.Second)
				rate.start, rate.delivered = time.Now(), f.deliveredBytes
				f.link = &s.pipe
				watchFallback, slowWrite = false, false
				probe = 0
			}
			return
		}
		f.acknowledge(a)
	}
	fallback := func() error {
		watchFallback = attempts == 0 && f.path.history
		s.path.abandon(f.outstanding, !f.isolatedGap())
		f.outstanding = 0
		if err := f.replayMissing(stream); err != nil {
			return err
		}
		f.releaseExtension()
		// Discard the old rate sample, repair queue and parity stripe.
		// A recovered flight starts at the next ordered record.
		f = downloadFlight{next: f.next, base: f.next, path: s.path}
		acks = nil
		return nil
	}
	if s.active.Load() {
		ready = nil
		f.link = &s.pipe
		acks = s.acks
	}
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	var current *downloadBlock
	var data []byte
	pace := time.NewTimer(time.Hour)
	defer pace.Stop()
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// A TLS write may have blocked longer than the packet timeout. Apply
		// already queued acknowledgements before retiring a healthy UDP path.
		for n := len(acks); n > 0 && acks != nil; n-- {
			feedback(<-acks)
		}
		// Old losses alone cannot justify abandoning a path that
		// delivered a full initial window beyond the last repair.
		// After a measured TLS stall, allow a second burst to clear
		// before choosing that path again. Individual repair limits and
		// loss of feedback still force fallback immediately.
		samples := uint64(groupWidth)
		if attempts != 0 && time.Now().Before(recoveredUntil) {
			samples *= 4
		}
		progress := rate.ordered != 0 && f.link != nil && rate.faster(time.Now(), f.deliveredBytes)
		if !progress && f.link != nil && f.path.history && f.confirmed >= samples && f.repaired*3 >= f.confirmed &&
			f.base <= f.highestRepaired+initialWindow && f.path.current() <= 2*initialWindow {
			if err := fallback(); err != nil {
				return err
			}
			continue
		}
		var credit <-chan struct{}
		var sendAt <-chan time.Time
		if slot := f.nextRepair(); slot != nil {
			if wait := s.path.paceRepair(time.Now()); wait > 0 {
				pace.Reset(wait)
				sendAt = pace.C
			} else {
				slot.queued = false
				slot.repairs++
				slot.sent = time.Now()
				if err := f.link.write(slot.data); err != nil {
					if e := fallback(); e != nil {
						return e
					}
				}
				continue
			}
		} else if current != nil {
			if len(data) > 0 {
				if f.link == nil {
					n := len(data)
					if slowWrite {
						slowWrite = false
						now := time.Now()
						// A competing stream may own the path during both
						// stalls. Only charge checks we actually attempt.
						if s.path.reserveOpeningRetry(now, 0, 1) {
							attempts++
							watchFallback = attempts < 2
							// The same numbered bytes travel on TLS even if the
							// probe is lost. Only an authenticated UDP receipt
							// for this previously unsent ID can reopen the path.
							var packet [downloadPrefix + downloadPayload]byte
							n = min(n, downloadPayload)
							binary.BigEndian.PutUint64(packet[:], f.next)
							copy(packet[downloadPrefix:], data[:n])
							if s.pipe.write(packet[:downloadPrefix+n]) == nil {
								probe, until, acks = f.next, now.Add(time.Second), s.acks
							}
						}
					}
					// A large write at the observed TLS rate could block
					// past the check deadline. Poll feedback between
					// smaller writes until the receipt window closes.
					if probe != 0 && rate.ordered != 0 && time.Now().Before(until) {
						budget := int(rate.ordered * uint64(maxYield) / uint64(time.Second))
						n = min(n, max(downloadPayload, budget))
					}
					var start time.Time
					if watchFallback {
						start = time.Now()
					}
					if err := stream(f.next, data[:n]); err != nil {
						return err
					}
					if watchFallback {
						if measured := writes.slowRate(n, time.Since(start)); measured > 0 && !time.Now().Before(until) {
							rate.ordered = measured
							slowWrite = true
						}
					}
					f.next++
					f.base = f.next
					data = data[n:]
					continue
				}
				if f.room() {
					var wait time.Duration
					credit, wait = s.path.reserve(time.Now())
					// A different stream owns every slot. With no UDP data
					// pending here, TLS can make progress without creating a
					// hole behind an unacknowledged packet on this stream.
					if credit != nil && f.base == f.next {
						if err := stream(f.next, data); err != nil {
							return err
						}
						f.next++
						f.base = f.next
						data = nil
						continue
					}
					if wait > 0 {
						pace.Reset(wait)
						sendAt = pace.C
					} else if credit == nil {
						n := min(len(data), downloadPayload)
						err := f.push(data[:n])
						// Short flights can end before three later packets arrive.
						// Repeat the first four records with fresh packet counters.
						if err == nil && f.next <= 5 {
							err = f.link.write(f.slot(f.next - 1).data)
						}
						data = data[n:]
						if err != nil {
							if e := fallback(); e != nil {
								return e
							}
						}
						continue
					}
				}
			} else if current.err == nil {
				if current.n == 0 {
					return io.ErrNoProgress
				}
				recycle <- current
				current = nil
			} else if current.err != io.EOF {
				return current.err
			} else if f.base == f.next {
				return stream(f.next, nil)
			} else if f.parity != nil && f.link != nil {
				if err := f.finishBlock(); err != nil {
					if e := fallback(); e != nil {
						return e
					}
					continue
				}
			}
		}
		var source <-chan *downloadBlock
		if current == nil {
			source = blocks
		}
		var timeout <-chan time.Time
		var behind uint64
		early := false
		if f.base < f.next && !f.slot(f.base).queued {
			oldest := f.slot(f.base)
			wait := f.timeout()
			deadline := oldest.sent.Add(wait)
			if oldest.received {
				// Bound the wait for a TLS prefix or a lost cumulative ACK.
				// The prefix does not suspend repairs of later datagrams.
				deadline = oldest.sent.Add(max(wait, 2*time.Second))
				if f.path.history && f.outstanding > 0 && f.srtt > 0 {
					// Older gaps already have selective feedback. Check
					// at most one ACK bitmap for a missing tail.
					first := f.base + 1
					if f.next-first > 64 {
						first = f.next - 64
					}
					for id := first; id < f.next; id++ {
						slot := f.slot(id)
						if !slot.received && !slot.queued && slot.repairs < 3 && slot.sent.Add(wait).Before(deadline) {
							deadline = slot.sent.Add(wait)
							behind = id
						}
					}
				}
			}
			if !openingDeadline.IsZero() && f.shortOpening() && f.srtt == 0 && oldest.repairs > 0 && !oldest.received && openingDeadline.Before(deadline) {
				deadline = openingDeadline
			}
			// After a successful recovery check, one batched receipt
			// may cover the entire first flight. Ask for it again within
			// the same timeout, even if the flight exceeds four records.
			recovered := !recoveredUntil.IsZero() && f.firstUDP > earlyReceipts && f.outstanding <= openingCredit
			if f.opening > 0 && f.base == f.firstUDP && (f.shortOpening() || recovered) && f.srtt == 0 && f.outstanding == int(f.next-f.firstUDP) {
				retry := f.slot(f.next - 1).sent.Add(f.opening)
				if retry.Add(f.opening * 2 / 3).Before(deadline) {
					deadline = retry
					early = true
				}
			}
			timer.Reset(time.Until(deadline))
			timeout = timer.C
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-credit:
		case <-sendAt:
		case current = <-source:
			data = current.data[:current.n]
		case <-ready:
			f.link = &s.pipe
			ready = nil
			acks = s.acks
		case ack := <-acks:
			feedback(ack)
		case <-timeout:
			if behind != 0 {
				f.queueRepair(behind)
				continue
			}
			if early {
				now := time.Now()
				delay := f.opening
				fits := now.Add(delay * 2 / 3).Before(f.slot(f.base).sent.Add(time.Second))
				f.opening = 0
				first := f.base
				if !f.shortOpening() {
					// Repeating the newest record requests a fresh cumulative
					// receipt and bitmap without replaying the whole flight.
					first = f.next - 1
				}
				if fits && s.path.reserveOpeningRetry(now, f.outstanding, int(f.next-first)) {
					// Wait one more retry interval before filling gaps on TLS.
					// A late wakeup cannot extend the original deadline.
					if s.path.history {
						openingDeadline = now.Add(delay)
					}
					// Keep the original send times. A failed retry must
					// not postpone TLS fallback or produce an RTT sample.
					for id := first; id < f.next; id++ {
						slot := f.slot(id)
						slot.repairs++
						if f.link.write(slot.data) != nil {
							if err := fallback(); err != nil {
								return err
							}
							break
						}
					}
				}
				continue
			}
			oldest := f.slot(f.base)
			// A lost opening record can stop the application from requesting
			// the body. Fill the gap on TLS. When all early retries vanished
			// or a measured opening exhausted a timed repair, require proof
			// that UDP works before using it for the body.
			partial := f.path.history && f.next <= 5 && f.srtt > 0 && oldest.repairs > 0
			if f.shortOpening() && oldest.repairs > 0 && f.outstanding > 0 && !oldest.received && (f.srtt == 0 || partial) {
				if partial || f.outstanding == int(f.next-f.firstUDP) {
					now := time.Now()
					if current != nil || !s.path.history || !s.path.reserveOpeningRetry(now, f.outstanding, 1) || f.link.write(oldest.data) != nil {
						if err := fallback(); err != nil {
							return err
						}
						continue
					}
					// An opening check can be lost or expire while the writer
					// is blocked. If the body later stalls on TLS, let it use
					// the same bounded checks as any other fallback.
					watchFallback = true
					probe = f.base
					until = now.Add(time.Second)
					f.link = nil
				}
				s.path.abandon(f.outstanding, false)
				f.outstanding = 0
				if err := f.replayMissing(stream); err != nil {
					return err
				}
				continue
			}
			// With one or two later receipts the tail cannot trigger
			// fast repair. At EOF even the last record can use TLS:
			// the ordered FIN already has to follow it. Never let
			// this lone missing receipt pause unrelated downloads.
			tail := f.next - f.base
			terminal := tail == 1 && current != nil && current.err == io.EOF
			gap := !bridged && f.next <= stripePrefix+1 && tail >= 2 && tail <= 3
			if (terminal || gap) && f.path.history && f.outstanding == 1 && f.confirmed >= 3 &&
				f.srtt > 0 && oldest.repairs > 0 && !oldest.received && len(data) == 0 {
				bridged = true
				f.path.abandon(1, false)
				f.outstanding = 0
				if err := f.replayMissing(stream); err != nil {
					return err
				}
				continue
			}
			// One exhausted gap near startup can otherwise move a large
			// response onto TLS. Require three confirmed later records.
			// Keep the gap in the reorder window until cumulative feedback
			// arrives. The TLS write releases credit without growing it.
			// Classify the missing record, even if a fast source has
			// already sent the rest of the opening window.
			if !bridged && f.path.history && f.base <= stripePrefix && oldest.repairs >= 3 && !oldest.received &&
				int(f.next-f.base)-f.outstanding >= 3 {
				// Adjacent gaps can prevent the first fill from releasing
				// even one later record. With a short response and no
				// more bytes ready, fill at most one ACK batch in order
				// instead of waiting for an impossible cumulative ACK.
				if f.next <= stripePrefix+1 && len(data) == 0 && f.outstanding > 1 && f.outstanding <= ackBatch {
					bridged = true
					f.path.abandon(f.outstanding, false)
					f.outstanding = 0
					if err := f.replayMissing(stream); err != nil {
						return err
					}
					continue
				}
				if err := f.fill(f.base, stream); err != nil {
					return err
				}
				bridged = true
				continue
			}
			// Substantial selective feedback beyond a body gap means the
			// datagram path is still working. Fill only the missing run,
			// retaining its slots until the receiver confirms the prefix.
			// Limit the extra ordered work to one ACK batch per transfer.
			if count := f.bodyGap(ackBatch - bodyFills); count != 0 {
				for id := f.base; id < f.base+uint64(count); id++ {
					if err := f.fill(id, stream); err != nil {
						return err
					}
					bodyFills++
				}
				continue
			}
			if !partial && !oldest.received && oldest.repairs < 3 && f.srtt > 0 {
				// A large rate drop may erase the tail and leave no further
				// selective feedback. Queue overdue gaps at the reduced rate.
				now := time.Now()
				queued := 0
				limit := 4
				minAge := f.timeout()
				// Repair up to one bitmap on the shared pacing clock.
				// For larger losses expand only the first attempt and
				// require fresh feedback on a repair within one RTT.
				progressing := f.path.history && oldest.repairs == 0 && now.Sub(f.repairReceipt) < f.srtt
				if f.path.expanded && (f.outstanding <= 64 || progressing) {
					limit = 64
					minAge -= min(15*time.Millisecond, minAge/8)
				}
				end := f.next
				if f.base < f.track.recoverTo {
					limit = 64
					end = f.track.recoverTo
				}
				for i := f.base; i < end && queued < limit; i++ {
					seg := f.slot(i)
					if seg.received || seg.repairs >= 3 || i != f.base && now.Sub(seg.sent) < minAge {
						continue
					}
					f.queueRepair(i)
					queued++
				}
				if queued > 0 {
					continue
				}
			}
			if attempts == 0 && f.path.history && f.outstanding > 64 && f.srtt > 0 && !oldest.received && oldest.repairs >= 3 {
				ok, err := f.drainBacklog(stream, acks)
				if err != nil {
					return err
				}
				if ok {
					recoveredUntil = f.repairReceipt.Add(time.Second)
					attempts++
					continue
				}
			}
			if err := fallback(); err != nil {
				return err
			}
		}
	}
}
