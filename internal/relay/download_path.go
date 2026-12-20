package relay

import (
	"sync"
	"sync/atomic"
	"time"
)

// All downloads on a validated socket compete for the same capacity.
// Waiting senders retain their own ACK, timeout and cancellation handling.
type downloadPath struct {
	lossy          atomic.Bool
	mu             sync.Mutex
	window, flight int
	round, repairs int
	base, best     time.Duration
	last, next     time.Time
	wake           chan struct{}
}

const initialWindow = 10

func (p *downloadPath) reserve(now time.Time) (<-chan struct{}, time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.window == 0 || p.flight == 0 && now.Sub(p.last) >= sessionIdle {
		p.window = initialWindow
		p.round, p.repairs = 0, 0
		p.lossy.Store(false)
		p.base, p.best = 0, 0
		p.next = time.Time{}
	}
	if p.flight >= p.window {
		if p.wake == nil {
			p.wake = make(chan struct{})
		}
		return p.wake, 0
	}
	// Pace a warm window instead of dumping a whole round into a new
	// socket queue. Allow small batches to account for timer granularity.
	if p.base > 0 && p.window > initialWindow {
		// Reserve headroom for repairs as the window approaches capacity.
		spacing := p.base / time.Duration(p.window+min(p.window, 96))
		if p.lossy.Load() {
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
			p.window = min(downloadWindow, p.window+min(p.window, 96))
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
