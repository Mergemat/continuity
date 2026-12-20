package session

import (
	"context"
	"sync"
	"time"
)

// A silent loss can leave TCP open. An unanswered write or a paused
// download can trigger one in-band check, never a recurring heartbeat.
type progress struct {
	mu    sync.Mutex
	wake  chan struct{}
	delay time.Duration
	since time.Time
	at    uint64
	// Owned only by the reader for this physical connection.
	burst    int
	lastData time.Time
}

func newProgress(handshake time.Duration) *progress {
	return &progress{wake: make(chan struct{}, 1), delay: min(3*time.Second, max(time.Second, 2*handshake))}
}

// While a large response is arriving, a download can stop indefinitely
// without another local write. Arm one quiet-period check for a burst,
// and never rearm it on the check's reply, credit, or a small response.
func (p *progress) download(s *Session, n int) {
	if p == nil || n == 0 {
		return
	}
	now := time.Now()
	if now.Sub(p.lastData) >= p.delay {
		p.burst = 0
	}
	p.lastData = now
	const threshold = 128 << 10
	p.burst = min(threshold, p.burst+n)
	if p.burst == threshold {
		p.arm(s)
	}
}

func (p *progress) arm(s *Session) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	mark := s.Received()
	// Start timing at the first write after a response. A continuous
	// upload on a stalled path cannot keep pushing the deadline back.
	if !p.since.IsZero() && p.at == mark {
		return
	}
	p.since, p.at = time.Now(), mark
	notify(p.wake)
}

func (p *progress) watch(ctx context.Context, s *Session, stop context.CancelFunc) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.wake:
		}
		p.mu.Lock()
		seen, start := p.at, p.since
		p.mu.Unlock()
		if seen != s.Received() {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(start.Add(p.delay))):
		}
		if seen != s.Received() || !s.HasFlows() {
			continue
		}
		if !s.signal(ping) {
			stop()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(max(2*time.Second, p.delay)):
		}
		if seen == s.Received() && s.HasFlows() {
			stop()
			return
		}
	}
}

func (s *Session) signal(kind byte) bool {
	select {
	case s.out <- frame{kind: kind}:
		return true
	default:
		return false
	}
}
func (f frame) application() bool { return f.kind == openTCP || f.kind == openUDP || f.kind == data }
