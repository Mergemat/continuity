package relay

import (
	"sync"
	"sync/atomic"
	"time"
)

// All downloads on a validated socket compete for the same capacity.
// Waiting senders retain their own ACK, timeout and cancellation handling.
type downloadPath struct {
	sampled        bool
	spacing        time.Duration
	expanded       bool
	extensions     atomic.Int32
	lossy          atomic.Bool
	mu             sync.Mutex
	window, flight int
	round, repairs int
	base, best     time.Duration
	last, next     time.Time
	wake           chan struct{}
}

const initialWindow = 10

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

func (p *downloadPath) target() int {
	return p.window + min(p.window, 3*p.ceiling()/16)
}

func (p *downloadPath) reserve(now time.Time) (<-chan struct{}, time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.window == 0 || p.flight == 0 && now.Sub(p.last) >= sessionIdle {
		p.window = initialWindow
		p.round, p.repairs = 0, 0
		p.lossy.Store(false)
		p.sampled = false
		p.spacing = 0
		p.base, p.best = 0, 0
		p.next = time.Time{}
	}
	// The first four records are sent twice. Leave space for their
	// copies in the initial burst until we have a measured round trip.
	if p.flight >= p.window || p.expanded && p.base == 0 && p.flight >= initialWindow-4 {
		if p.wake == nil {
			p.wake = make(chan struct{})
		}
		return p.wake, 0
	}
	// Pace a warm window instead of dumping a whole round into a new
	// socket queue. Allow small batches to account for timer granularity.
	if p.base > 0 && p.window > initialWindow {
		// Reserve headroom for repairs as the window approaches capacity.
		spacing := p.interval()
		if !p.expanded && p.lossy.Load() {
			spacing += spacing * parityCount / groupWidth
		}
		if p.next.After(now) {
			return nil, p.next.Sub(now)
		}
		if floor := now.Add(-7 * spacing); p.next.Before(floor) {
			p.next = floor
		}
		p.next = p.next.Add(spacing)
	}
	p.last = now
	p.flight++
	return nil, 0
}

func (p *downloadPath) release(n int) {
	p.flight -= n
	if p.wake != nil && p.flight < p.window {
		close(p.wake)
		p.wake = nil
	}
}

func (p *downloadPath) abandon(n int, stalled bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if stalled {
		p.window = initialWindow
		p.round, p.repairs = 0, 0
		p.best = 0
		p.spacing = 0
		p.next = time.Time{}
	}
	p.release(n)
}

// Treat an isolated reordering event differently from a round of sustained
// loss. Use the minimum sample in the round to avoid reacting to ACK bursts.
func (p *downloadPath) delivered(elapsed time.Duration, repaired bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if repaired {
		p.repairs++
		p.lossy.Store(true)
	} else if elapsed > 0 {
		if p.base == 0 || elapsed < p.base {
			p.base = elapsed
		}
		if p.best == 0 || elapsed < p.best {
			p.best = elapsed
		}
	}
	p.round++
	if p.round >= p.window {
		if p.repairs == 0 && p.window >= 128 {
			p.lossy.Store(false)
		}
		switch {
		case p.repairs*4 >= p.round || p.best > p.base+p.base/2+10*time.Millisecond:
			p.window = max(initialWindow, p.window*7/10)
		case p.repairs*5 >= p.round || p.best > p.base+p.base/4+5*time.Millisecond:
			p.window = max(initialWindow, p.window*9/10)
		default:
			p.window = min(p.ceiling(), p.target())
			// A shallow queue can overflow well before delay grows
			// by 25% of a long RTT. Track a separate pacing interval.
			if p.spacing > 0 {
				p.window = min(p.window, max(initialWindow, int(p.base/p.spacing)*5/4))
				if p.best > p.base+12*time.Millisecond {
					p.spacing = min(p.base/initialWindow, p.spacing+p.spacing/10)
				} else if p.best > 0 && p.best < p.base+6*time.Millisecond {
					p.spacing -= p.spacing / 128
				}
			}
		}
		p.round, p.repairs = 0, 0
		p.best = 0
	}
	p.release(1)
}

func (p *downloadPath) current() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.window
}

// Only the first four records receive immediate feedback. In a fresh
// session these can give a delivery sample before a full round returns.
// Never extrapolate from a single ACK or count padding and duplicates.
type ackBurst struct {
	first, sent, second time.Time
	count               uint64
}

func (b *ackBurst) observe(p *downloadPath, a downloadAck, slot *downloadSegment) {
	if !p.expanded || a.delivered != a.seen || a.seen != b.count+1 || len(slot.data) < downloadPrefix+1024 {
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
	span := max(a.at.Sub(b.first), slot.sent.Sub(b.sent), 4*time.Millisecond)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sampled || p.window > 2*initialWindow || p.repairs != 0 || p.lossy.Load() || p.base < 80*time.Millisecond {
		return
	}
	p.sampled = true
	// Each of these three records has two wire copies. Use both
	// intervals only when they agree and the sender had a real burst.
	// An isolated late ACK must not cap the entire session.
	x, y := b.second.Sub(b.first), a.at.Sub(b.second)
	if min(x, y) > 0 && max(x, y) <= 2*min(x, y) && slot.sent.Sub(b.sent) < min(x, y) {
		p.spacing = min((x+y)/4, p.base/initialWindow)
	}
	// Two packet intervals at half the observed rate, paced on the same
	// shared path. The session can apply this sample only once before idle.
	target := min(64, int(p.base/span))
	if target > p.window {
		p.window = target
		p.release(0)
	}
}

// A stripe can carry 64 extra packets. Debit their actual cost from
// the shared clock, one row at a time, without holding the path lock
// during I/O. Bound the pause so feedback handling stays responsive.
func (p *downloadPath) chargeRow(now time.Time, packets int) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.base <= 0 || p.window <= initialWindow {
		return 0
	}
	wait := min(p.next.Sub(now), 2*time.Millisecond)
	if p.next.Before(now) {
		p.next = now
	}
	p.next = p.next.Add(time.Duration(packets) * p.interval())
	return max(wait, 0)
}

func (p *downloadPath) interval() time.Duration {
	return max(p.spacing, p.base/time.Duration(p.target()))
}
