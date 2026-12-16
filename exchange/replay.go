package exchange

import (
	"sync"
	"sync/atomic"
	"time"
)

const expandedCredit = flowCredit + flowCredit/2

// ReplayBudget lends sustained downloads replay space in 512 KiB units.
// Zero disables lending. A smaller limit never revokes outstanding credit.
// The pool tracks active counts by authenticated peer, never payloads.
type ReplayBudget struct {
	used, limit atomic.Int32
	mu          sync.Mutex
	active      map[[32]byte]replayPeer
}

type replayPeer struct {
	count            int
	interactiveUntil time.Time
}

// A second opening can be a short exchange that never earns a bulk
// slot. Retain its timestamp only while this peer has a bulk transfer.
func (p *ReplayBudget) opening(peer [32]byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if state, ok := p.active[peer]; ok {
		state.interactiveUntil = time.Now().Add(time.Second)
		p.active[peer] = state
	}
}

func (p *ReplayBudget) bulk(peer [32]byte, delta int) replayPeer {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active == nil {
		p.active = make(map[[32]byte]replayPeer)
	}
	state := p.active[peer]
	state.count += delta
	if state.count == 0 {
		delete(p.active, peer)
	} else if delta != 0 {
		p.active[peer] = state
	}
	return state
}

// Session.mu protects the activity marker and the ring. Ordinary small
// transfers never acquire an activity slot. Only a cumulative receipt
// can release data. Stop new reads while an oversized ring drains.
func (s *Session) replayCredit(pos uint64, now time.Time, path *replayPath) {
	f := s.flow
	if s.replay == nil || pos < ackStep || s.ctx.Err() != nil {
		return
	}
	if s.outEOF {
		s.releaseBulk()
		return
	}
	delta := 0
	if !f.bulk {
		f.bulk = true
		delta = 1
	}
	peer := s.replay.bulk(s.peer, delta)
	interactive := now.Before(peer.interactiveUntil)
	if peer.count > 1 || f.draining || f.loans() > 1 && (interactive || path == nil || path.token != f.sender) {
		f.draining = len(f.pages) > flowCredit/pageSize
		f.lastCredit = now
		f.previousGap, f.creditLag = 0, 0
		f.burst = false
		return
	}
	if !interactive && f.growQUIC(s.replay, pos, now, path) {
		return
	}
	f.considerGrowth(s.replay, pos, now)
}

// Called under Session.mu on a quiet response, EOF or session shutdown.
func (s *Session) releaseBulk() {
	f := s.flow
	if f.bulk {
		s.replay.bulk(s.peer, -1)
		f.bulk = false
		f.previousGap, f.creditLag = 0, 0
		f.burst = false
	}
	f.draining = len(f.pages) > flowCredit/pageSize
}

func (s *Session) shrinkReplay() {
	f := s.flow
	// A producer already in Read may still append one more page.
	if !f.draining || f.end-f.base > flowCredit-pageSize {
		return
	}
	n := f.loans()
	f.resize(f.base, flowCredit/pageSize)
	f.probeUntil = time.Time{}
	f.draining = false
	s.replay.used.Add(-n)
}

// SetLimit caps concurrent 512 KiB allowances at eight (4 MiB total).
func (p *ReplayBudget) SetLimit(n int) { p.limit.Store(int32(min(8, max(0, n)))) }

func (p *ReplayBudget) acquire() bool {
	for n := p.used.Load(); n < p.limit.Load(); n = p.used.Load() {
		if p.used.CompareAndSwap(n, n+1) {
			return true
		}
	}
	return false
}

// Called under Session.mu before committing an advancing credit. A gap
// followed by a burst of credits while the producer remains full indicates
// that one MiB did not cover this path's bandwidth-delay product.
func (f *flowBuffer) considerGrowth(pool *ReplayBudget, pos uint64, now time.Time) {
	gap := now.Sub(f.lastCredit)
	prev := f.previousGap
	f.lastCredit, f.previousGap = now, gap
	if len(f.pages) > flowCredit/pageSize {
		// A long pause once per window is normal on a high RTT path.
		// Two successive slow credits suggest persistent backpressure.
		if gap > 130*time.Millisecond && prev > 130*time.Millisecond {
			f.draining = true
		}
		return
	}
	// A single delayed ACK followed by a burst can also be jitter.
	// Suppress expansion when the base window has recently sustained
	// about 45 Mbps. Limit the history so a path change can recover.
	step := pos - f.base
	// After several full windows, allow a longer wait for credit.
	// Keep the full-ring, burst-rate and pooled allowance checks.
	maxPause := 400 * time.Millisecond
	if pos >= 4*flowCredit {
		maxPause = 550 * time.Millisecond
	}
	if gap <= maxPause {
		target := time.Duration(step) * 47 * time.Millisecond / ackStep
		f.creditLag = min(200*time.Millisecond, max(-200*time.Millisecond, f.creditLag+gap-target))
	} else {
		f.creditLag = 0
	}
	// Require two adjacent, full 256 KiB steps after the gap,
	// allowing one frame of variation.
	quick := gap <= 45*time.Millisecond && f.end-f.base == flowCredit &&
		step >= ackStep-pageSize && step <= ackStep+pageSize
	burst := f.burst
	f.burst = quick && prev >= 70*time.Millisecond && prev <= maxPause
	if pos < 2*flowCredit || !quick || !burst || prev+gap > 75*time.Millisecond ||
		f.creditLag < 0 || !pool.acquire() {
		return
	}
	// At least a full page has been released, so the two ends of the
	// retained range cannot alias in the old ring, even on partial frames.
	f.creditLag = 0
	f.resize(pos, expandedCredit/pageSize)
}

func (f *flowBuffer) resize(pos uint64, n int) {
	pages := make([][]byte, n)
	for i := pos / pageSize; pos < f.end && i*pageSize < f.end; i++ {
		pages[i%uint64(len(pages))] = f.pages[i%uint64(len(f.pages))]
	}
	f.pages = pages
}
