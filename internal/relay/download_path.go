package relay

import (
	"math/bits"
	"sync"
	"sync/atomic"
	"time"
)

// All downloads on a validated socket compete for the same capacity.
// Waiting senders retain their own ACK, timeout and cancellation handling.
type downloadPath struct {
	train                 time.Time
	trainLeft             int
	previous              time.Duration
	cooldown              int
	shifted               bool
	sampled               bool
	spacing               time.Duration
	expanded              bool
	history               bool
	extensions            atomic.Int32
	lossy                 atomic.Bool
	mu                    sync.Mutex
	window, flight        int
	round, repairs, clean int
	base, best            time.Duration
	last, next            time.Time
	resume                time.Time
	validated             time.Time
	validationRTT         time.Duration
	reduced, probed       time.Time
	windowCut             time.Time
	wake                  chan struct{}
}

const (
	initialWindow = 10
	openingCredit = initialWindow - 4 // Leave room for the first four copies.
)

// The peer advertises its receive capacity once, on the TLS grant.
// Only a few streams can hold additional history at once. Exhausting
// this allowance never blocks admission or changes the base window.
func (p *downloadPath) extend() bool {
	if !p.expanded {
		return false
	}
	for {
		n := p.extensions.Load()
		if n >= wideTransfers {
			return false
		}
		if p.extensions.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

func (p *downloadPath) ceiling() int {
	if p.expanded {
		return expandedWindow
	}
	return downloadWindow
}

// On a long, lightly repaired path without a tighter rate estimate,
// pace toward the next window while the current one is still draining.
// credit always enforces the negotiated network limit.
func (p *downloadPath) target() int {
	if p.expanded && p.window >= downloadWindow && p.base >= 80*time.Millisecond && p.best <= p.base+12*time.Millisecond && p.repairs*16 <= p.round && p.spacing == 0 {
		return p.window + min(p.window, 3*expandedWindow/8)
	}
	return p.window + min(p.window, 3*p.ceiling()/16)
}

func (p *downloadPath) reserve(now time.Time) (<-chan struct{}, time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.window == 0 || p.flight == 0 && now.Sub(p.last) >= sessionIdle {
		p.previous, p.cooldown, p.shifted = 0, 0, false
		p.train = time.Time{}
		p.trainLeft = 0
		p.window = initialWindow
		p.round, p.repairs = 0, 0
		p.clean = 0
		p.lossy.Store(false)
		p.sampled = false
		p.reduced, p.probed, p.windowCut = time.Time{}, time.Time{}, time.Time{}
		p.spacing = 0
		p.base, p.best = 0, 0
		p.next = time.Time{}
	}
	// The first four records are sent twice. Leave space for their
	// copies in the initial burst until we have a measured round trip.
	if p.flight >= p.credit() || p.expanded && p.base == 0 && p.flight >= openingCredit {
		if p.wake == nil {
			p.wake = make(chan struct{})
		}
		return p.wake, 0
	}
	if wait := p.pace(now); wait > 0 {
		return nil, wait
	}
	p.last = now
	p.flight++
	return nil, 0
}

func (p *downloadPath) release(n int) {
	p.flight -= n
	if p.wake != nil && p.flight < p.credit() {
		close(p.wake)
		p.wake = nil
	}
}

// Failed downloads on a shared socket should not make every new request
// wait for the same repairs. Admission resumes even if TLS stays busy.
func (p *downloadPath) available(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !now.Before(p.resume)
}

func (p *downloadPath) abandon(n int, stalled bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if stalled {
		if p.history {
			p.resume = time.Now().Add(sessionIdle)
		}
		if n == p.flight {
			p.base = 0
			p.sampled = false
			p.clean = 0
			p.lossy.Store(false)
		}
		p.previous, p.cooldown, p.shifted = 0, 0, false
		p.train = time.Time{}
		p.trainLeft = 0
		p.window = initialWindow
		p.round, p.repairs = 0, 0
		p.best = 0
		p.reduced, p.probed, p.windowCut = time.Time{}, time.Time{}, time.Time{}
		p.spacing = 0
		p.next = time.Time{}
	}
	p.release(n)
}

// The first delay that can shrink the window must also be eligible
// for a baseline update once the path settles.
func (p *downloadPath) delayLimit() time.Duration {
	return p.base + p.base/4 + 5*time.Millisecond
}

// Treat an isolated reordering event differently from a round of sustained
// loss. Use the minimum sample in the round to avoid reacting to ACK bursts.
func (p *downloadPath) delivered(elapsed time.Duration, repaired bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if repaired {
		p.repairs++
		p.clean = 0
		p.lossy.Store(true)
	} else if elapsed > 0 {
		if p.base == 0 || elapsed < p.base {
			p.base = elapsed
		}
		if p.best == 0 || elapsed < p.best {
			p.best = elapsed
		}
	}
	if !repaired && p.lossy.Load() {
		p.clean++
		if p.clean >= max(128, p.window/2) {
			p.lossy.Store(false)
		}
	}
	p.round++
	if p.round >= p.window {
		previous := p.previous
		// A change in propagation delay is not a queue that grows on
		// every round. Require two settled samples and little loss before
		// replacing the stale minimum. A faster path still wins immediately.
		if p.expanded && p.best > 0 {
			floor := min(p.best, previous)
			shift := floor > p.base+32*time.Millisecond && p.best <= previous+8*time.Millisecond
			// A smaller shift can still reduce credit every round. Only
			// relearn it when the cuts have left less than one baseline
			// RTT of paced data in flight and the two minima agree.
			plateau := floor > p.delayLimit() && (p.best-previous).Abs() <= time.Millisecond &&
				p.spacing > 0 && p.window < int(p.base/p.spacing)
			if (shift || plateau) && p.repairs*8 < p.round {
				p.base = floor
				p.shifted = true
			}
			p.previous = p.best
		}
		// A repair receipt can describe traffic sent a round trip before
		// the cut, then retransmitted a round trip later. Hold the smaller
		// window through that feedback only while fresh RTTs stay flat.
		switch {
		case p.history && p.repairs*5 >= p.round && p.best > 0 && p.best <= p.base+5*time.Millisecond && time.Since(p.windowCut) < 2*p.base:
			// Neither open more credit nor charge the same loss again.
		case p.repairs*4 >= p.round || p.best > p.base+p.base/2+10*time.Millisecond:
			p.windowCut = time.Now()
			p.window = max(initialWindow, p.window*7/10)
		case p.repairs*5 >= p.round || p.best > p.delayLimit():
			p.windowCut = time.Now()
			p.window = max(initialWindow, p.window*9/10)
		default:
			p.window = min(p.ceiling(), p.target())
			if p.spacing > 0 {
				p.adjustSpacing(previous)
			}
		}
		p.round, p.repairs = 0, 0
		p.best = 0
	}
	p.release(1)
}

// Called with mu held after a delivery round. Respond to new growth
// instead of applying the same penalty repeatedly to a stable delay.
func (p *downloadPath) adjustSpacing(previous time.Duration) {
	budget := int(p.base / p.spacing)
	p.window = min(p.window, max(initialWindow, budget*5/4))
	threshold := p.base + 12*time.Millisecond
	if p.best > threshold && (previous <= threshold || p.best > previous+3*time.Millisecond) {
		p.cooldown = 4
		p.spacing = min(p.base/initialWindow, p.spacing+p.spacing/10)
		return
	}
	if p.best == 0 || p.best >= p.base+6*time.Millisecond {
		return
	}
	if p.cooldown > 0 {
		p.cooldown--
	}
	// Recover a stale low estimate only after four healthy rounds.
	// Never accelerate through explicit congestion backoff.
	if p.shifted && p.reduced.IsZero() && p.cooldown == 0 && p.repairs*8 <= p.round && p.window >= budget && p.spacing >= 200*time.Microsecond {
		p.spacing -= p.spacing / 8
		return
	}
	p.spacing -= p.spacing / 128
}

func (p *downloadPath) current() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.window
}

// The first records receive immediate feedback. In a fresh
// session these can give a delivery sample before a full round returns.
// Never extrapolate from a single ACK or count padding and duplicates.
type ackBurst struct {
	first, sent, second time.Time
	count, last         uint64
}

func (b *ackBurst) observe(p *downloadPath, a downloadAck, slot *downloadSegment) {
	if !p.expanded || b.count == 3 || a.seen <= b.last || !p.history && a.seen != b.count+1 {
		return
	}
	// A TLS prefix or a short first read may precede the first full
	// UDP records. Only sample adjacent records with equal copy counts.
	if a.seen != b.last+1 || a.seen == 5 {
		b.count = 0
	}
	b.last = a.seen
	if a.delivered != a.seen || len(slot.data) < downloadPrefix+1024 {
		b.count = 0
		return
	}
	b.count++
	if b.count == 1 {
		b.first = a.at
		b.sent = slot.sent
		return
	}
	if b.count == 2 {
		b.second = a.at
	}
	if b.count != 3 {
		return
	}
	// Take the longer of the receive and send intervals. Cap the estimate
	// even when the return path compresses multiple ACKs into one burst.
	span := max(a.at.Sub(b.first), slot.sent.Sub(b.sent), 2*time.Millisecond)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.base < minRateRTT || !b.sent.After(p.reduced) {
		return
	}
	// A repaired handshake can leave a new path at ten records for
	// several rounds. A fresh train on the next stream can start
	// conservatively even while the loss marker is still set.
	if p.repairs != 0 || p.lossy.Load() {
		if !p.sampled && p.window <= 2*initialWindow && p.spacing == 0 && p.base >= 125*time.Millisecond && p.history && p.reduced.IsZero() {
			p.window = max(p.window, min(64, int(p.base/span)))
			p.release(0)
		}
		return
	}
	// Only records 1..4 have a second copy. Later receipts measure
	// one datagram interval per original.
	copies := 2
	if a.seen > 4 {
		copies = 1
	}
	x, y := b.second.Sub(b.first), a.at.Sub(b.second)
	if min(x, y) > 0 && max(x, y) <= 2*min(x, y) && slot.sent.Sub(b.sent) < min(x, y) {
		step := min((x+y)/time.Duration(2*copies), p.base/initialWindow)
		if p.sampled || p.window > 2*initialWindow {
			// A new stream can demonstrate recovery after a slow period.
			// Require a substantial change and limit the probe to twice
			// the previous pacing rate per round trip.
			if step < p.spacing*3/4 && a.at.Sub(p.probed) >= p.base {
				p.probed = a.at
				p.spacing = max(step, p.spacing/2)
			}
			return
		}
		// A noisy first train can otherwise cap every later transfer.
		if max(x, y) <= min(x, y)*11/10 {
			p.spacing = step
		}
	}
	if p.sampled || p.window > 2*initialWindow {
		return
	}
	p.sampled = true
	// Use half the observed wire rate. On a fresh long path with
	// extended history the first three originals span four packet
	// intervals, including the intervening copies. Keep the startup cap.
	target := int(p.base / span)
	if p.history && p.base >= 125*time.Millisecond && copies == 2 && p.windowCut.IsZero() && p.reduced.IsZero() {
		target *= 2
	}
	target = min(128, target)
	// Only grow beyond the default startup cap on a consistent train.
	// Use at most half of the inferred packets per round trip.
	if p.spacing >= 50*time.Microsecond && max(x, y) <= min(x, y)*5/4 {
		target = max(target, min(downloadWindow, int(p.base/(2*p.spacing))))
	}
	if target > p.window {
		p.window = target
		p.release(0)
	}
}

// A stripe can carry 64 extra packets. Debit their actual cost from
// the shared clock, one row at a time, without holding the path lock
// during I/O. Bound the pause so feedback handling stays responsive.
func (p *downloadPath) chargeRow(now time.Time, packets int) (time.Duration, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.base <= 0 || p.window <= initialWindow && p.spacing == 0 {
		return 0, true
	}
	// Stop adding optional redundancy when previous rows already
	// consumed the pacing budget. A full stripe can otherwise put
	// hundreds of milliseconds of queued data on a narrow path.
	if p.next.Sub(now) > 8*time.Millisecond {
		return 0, false
	}
	wait := min(p.next.Sub(now), 2*time.Millisecond)
	if p.next.Before(now) {
		p.next = now
	}
	p.next = p.next.Add(time.Duration(packets) * p.interval())
	return max(wait, 0), true
}

func (p *downloadPath) interval() time.Duration {
	return max(p.spacing, p.base/time.Duration(p.target()))
}

// Retransmissions retain their original flight credit, but still consume
// wire time. They must be able to run even when the window is full.
func (p *downloadPath) paceRepair(now time.Time) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pace(now)
}

// Group already budgeted packets to measure spare capacity. A slow
// estimate can cap the window below 96 indefinitely, even after the
// bottleneck clears. On those paths wait until pacing limits delivery
// and both the previous and current round show little queueing.
func (p *downloadPath) trainSize(now time.Time, spacing time.Duration) int {
	if !p.history || p.spacing < trainMin || p.base < minRateRTT || p.flight < ackBatch ||
		now.Sub(p.reduced) < p.base || now.Sub(p.train) < p.base/4 {
		return 0
	}
	if p.window >= 96 && spacing <= twoBatchMax {
		if p.window-p.flight >= 2*ackBatch {
			return 2 * ackBatch
		}
		return 0
	}
	if p.window < int(p.base/spacing) || p.window-p.flight < 4 || p.cooldown > 0 ||
		p.previous == 0 || p.best == 0 || max(p.previous, p.best) > p.base+6*time.Millisecond ||
		p.lossy.Load() || p.repairs != 0 || now.Sub(p.windowCut) < 2*p.base || now.Sub(p.train) < p.base/2 {
		return 0
	}
	// Advance at most a quarter RTT, capped at 16 ms. On slower paths
	// even a single batch may exceed that budget.
	n := min(p.credit()-p.flight, 1+int(min(p.base/4, 16*time.Millisecond)/spacing))
	if spacing > twoBatchMax {
		return min(n, ackBatch)
	}
	return min(n, 2*ackBatch)
}

func (p *downloadPath) pace(now time.Time) time.Duration {
	// Pace a warm window instead of dumping a whole round into a new
	// socket queue. Allow small batches to account for timer granularity.
	if p.base > 0 && (p.window > initialWindow || p.spacing > 0) {
		// Reserve headroom for repairs as the window approaches capacity.
		spacing := p.interval()
		if !p.expanded && p.lossy.Load() {
			spacing += spacing * parityCount / groupWidth
		}
		// Charge every send to the same clock. The short deadline
		// discards unused slots if the source stops producing data.
		if p.trainLeft > 0 && now.Sub(p.train) < 5*time.Millisecond {
			p.trainLeft--
			p.next = p.next.Add(spacing)
			return 0
		}
		if p.next.After(now) {
			return p.next.Sub(now)
		}
		if n := p.trainSize(now, spacing); n >= 3 {
			p.train = now
			p.trainLeft = n - 1
			p.next = now
		}
		// A millisecond timer tick can cover more than one batch
		// on a fast path. Reclaim elapsed slots, never future ones.
		slack := (ackBatch - 1) * spacing
		if p.history && p.window >= downloadWindow {
			slack = max(slack, min(1250*time.Microsecond, (2*ackBatch-1)*spacing))
		}
		if floor := now.Add(-slack); p.next.Before(floor) {
			p.next = floor
		}
		p.next = p.next.Add(spacing)
	}
	return 0
}

// During a sudden capacity drop, ACKs for a full flight can take several
// seconds. Estimate delivery from original packets received during a gap,
// using fresh ACKs only. Discard stale or incomplete bitmap ranges.
type deliveryTrack struct {
	priorACK, priorTX, verified time.Time
	fast                        time.Duration
	sampleACK, sampleSent       time.Time
	sampleID                    uint64
	start                       time.Time
	last                        uint64
	recoverTo, protectTo        uint64
	received, offered, runs     int
	originals                   int
}

// When no startup rate was available, detect a growing queue before
// it overflows. Compare the same interval at both ends of the ACK loop.
// Ignore short trains, compressed ACKs and long pauses. Sustained loss
// has a separate backoff and can supersede this initial estimate.
func (d *deliveryTrack) measure(p *downloadPath, a downloadAck, sent time.Time) {
	elapsed := a.at.Sub(d.sampleACK)
	records := a.seen - d.sampleID
	if d.sampleID != 0 && elapsed <= 250*time.Millisecond {
		if records < 128 || elapsed < 60*time.Millisecond {
			return
		}
		emitted := sent.Sub(d.sampleSent)
		if elapsed > emitted+3*time.Millisecond && elapsed < 2*emitted {
			p.mu.Lock()
			if p.spacing == 0 && p.window >= downloadWindow && a.at.Sub(sent) > p.base+3*time.Millisecond && d.sampleSent.After(p.reduced) {
				p.spacing = elapsed / time.Duration(records)
			}
			p.mu.Unlock()
		}
	}
	d.sampleID, d.sampleACK, d.sampleSent = a.seen, a.at, sent
}

func (d *deliveryTrack) observe(p *downloadPath, a downloadAck, sent time.Time, next uint64) {
	if !p.expanded || a.at.IsZero() || a.seen <= d.last {
		return
	}
	// Cover a severe burst for half a window, at least one stripe.
	// The protection budget is independent of congestion backoff.
	if a.seen >= 64 && bits.OnesCount64(a.history) <= 48 {
		d.protectTo = next + uint64(max(groupWidth*stripeLanes, p.current()/2))
	}
	d.measure(p, a, sent)
	n := a.seen - d.last
	d.last = a.seen
	span := a.at.Sub(d.start)
	if n > 64 || span >= 150*time.Millisecond {
		d.received, d.offered, d.runs, d.originals, d.start = 0, 0, 0, 0, a.at
		return
	}
	mask := uint64(1)<<n - 1
	// The current ACK has not released its slots yet. Reconcile the
	// previous range with unique original receipts before adding only
	// the new bitmap positions, so repeats cannot inflate the rate.
	d.received = max(d.received, d.originals) + bits.OnesCount64(a.history&mask)
	// Rising edges in receipt order count successful arrivals
	// directly following a missing record. Bit 63 has no predecessor.
	d.runs += bits.OnesCount64((a.history &^ (a.history >> 1)) & mask &^ (uint64(1) << 63))
	d.offered += int(n)
	if d.offered < 16 || span < 12*time.Millisecond {
		return
	}
	// A single radio outage makes one long hole. Congestion also
	// loses records between arrivals as the queue repeatedly fills.
	if d.received*4 <= 3*d.offered && d.runs < 6 {
		return
	}
	received, offered := d.received, d.offered
	d.received, d.offered, d.runs, d.originals, d.start = 0, 0, 0, 0, a.at
	// Cross-check the short timing sample against a full receipt
	// history. A brief cluster can otherwise throttle a healthy path.
	if received < 2 || received*4 > 3*offered || (a.seen >= 64 && bits.OnesCount64(a.history) > 48) {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !sent.After(p.reduced) || p.base <= 0 || a.at.Sub(sent) <= p.base+10*time.Millisecond {
		return
	}
	step := min(span/time.Duration(received-1), p.base/initialWindow)
	if step <= p.interval() {
		return
	}
	d.recoverTo = next
	p.clean = 0
	p.lossy.Store(false)
	p.trainLeft = 0
	p.train = time.Time{}
	d.fast = 0
	p.reduced = a.at
	p.spacing = step
	p.window = min(p.window, max(initialWindow, int(p.base/step)*5/4))
	p.round, p.repairs, p.best = 0, 0, 0
}

// A lightly repaired round can open one extra slot per receipt as feedback
// arrives. Keep the same round boundary and the same rate ceiling.
func (p *downloadPath) credit() int {
	if !p.expanded || p.base == 0 || p.repairs*8 > p.round || p.best > p.base+12*time.Millisecond {
		return p.window
	}
	return min(p.window+p.round, p.target(), p.ceiling())
}

// The authenticated challenge can time the first retry before any
// download has been acknowledged. It grants no extra send credit.
func (p *downloadPath) validatedAt(start, end time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.validated, p.validationRTT = end, end.Sub(start)
	// A challenge already in flight when the path failed proves nothing
	// about recovery. Require a fresh full-size exchange after a quiet
	// second. Keep the reduced window until real data is acknowledged.
	if p.history && end.Before(p.resume) && !start.Before(p.resume.Add(time.Second-sessionIdle)) &&
		p.validationRTT > 0 && p.validationRTT < 400*time.Millisecond {
		p.resume = time.Time{}
	}
}

func (p *downloadPath) openingRTT(now time.Time) time.Duration {
	if p.history && p.base == 0 && now.Sub(p.validated) < sessionIdle {
		return p.validationRTT
	}
	return p.base
}

// Leave time for the retry to arrive before the one-second deadline.
func (p *downloadPath) openingDelay() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	rtt := p.openingRTT(time.Now())
	if !p.expanded || rtt <= 0 || rtt >= 400*time.Millisecond {
		return 0
	}
	floor := 200 * time.Millisecond
	if p.history {
		floor = 100 * time.Millisecond
	}
	return max(floor, rtt+rtt/2)
}

func (p *downloadPath) reserveOpeningRetry(now time.Time, outstanding, copies int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	rtt := p.openingRTT(now)
	// A single opening hole already owns one slot. Its last copy can
	// use that slot while other streams are active, but must still pay
	// for its turn on the shared pacing clock. New probes and batches
	// require exclusive use of the path.
	shared := p.history && outstanding == 1 && copies == 1 && p.flight > 1 && p.flight <= p.credit()
	if (!shared && p.flight != outstanding) || p.next.After(now) || rtt <= 0 {
		return false
	}
	p.next = now.Add(time.Duration(copies) * max(p.interval(), rtt/time.Duration(p.target())))
	return true
}

const (
	minRateRTT  = 40 * time.Millisecond
	trainMin    = 60 * time.Microsecond
	twoBatchMax = 1600 * time.Microsecond
)

// A narrow train can fit in a single ACK. Time its contiguous, full-size
// originals from the first send, subtracting only the baseline RTT.
// Queueing and the receiver's delayed ACK both count against the sample.
func (f *downloadFlight) batchSpacing(a downloadAck, sent time.Time, base time.Duration) time.Duration {
	if a.delivered != a.seen {
		return 0
	}
	first := sent
	n := 0
	for id := a.seen; id >= f.base && id > earlyReceipts && n < ackBatch; id-- {
		slot := f.slot(id)
		if slot.received || slot.repairs != 0 || len(slot.data) < downloadPrefix+1024 ||
			sent.Sub(slot.sent) > time.Millisecond || a.history&(1<<n) == 0 {
			break
		}
		first = slot.sent
		n++
	}
	if n < 3 || a.at.Sub(first) < base {
		return 0
	}
	return max(a.at.Sub(first)-base, sent.Sub(first)) / time.Duration(n-1)
}

// Require two separate intact bursts that both arrived substantially
// faster than the current pacing estimate. Use the slower measurement,
// cap the gain at 2x per RTT and ignore feedback from before a backoff.
func (f *downloadFlight) sampleTrain(a downloadAck, sent time.Time) {
	d, p := &f.track, f.path
	count := a.seen - d.last
	rx, tx := a.at.Sub(d.priorACK), sent.Sub(d.priorTX)
	d.priorACK, d.priorTX = a.at, sent
	if count < 3 || count > 12 || tx < 0 || rx <= 0 || bits.OnesCount64(a.history&(uint64(1)<<count-1)) != int(count) {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.spacing < trainMin || p.train.IsZero() || sent.Before(p.reduced) ||
		a.at.Sub(p.reduced) < 2*p.base || a.at.Sub(p.probed) < p.base || p.repairs*8 > p.round {
		return
	}
	var step time.Duration
	if p.spacing > twoBatchMax {
		step = f.batchSpacing(a, sent, p.base)
	} else if count >= 6 && tx <= 3*time.Millisecond {
		step = max(rx, tx) / time.Duration(count)
	}
	if step <= 0 || step > p.spacing*3/5 || a.at.Sub(sent) > p.base+60*time.Millisecond {
		return
	}
	if d.fast == 0 || d.verified.Before(p.reduced) || a.at.Sub(d.verified) > p.base*2 {
		d.verified, d.fast = a.at, step
		return
	}
	if a.at.Sub(d.verified) < p.base/8 {
		return
	}
	p.spacing = max(p.spacing/2, max(step, d.fast)*5/4)
	p.probed = a.at
	d.fast = 0
}
