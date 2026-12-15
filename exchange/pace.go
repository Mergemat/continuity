package exchange

import (
	"context"
	"sync"
	"time"
)

// Require two consecutive low-rate windows. Count time spent reading
// network frames only. Ignore startup, heartbeats and sparse exchanges.
type pace struct {
	started bool
	bytes   int
	wait    time.Duration
	slow    bool
}

const paceWindow = 96 << 10

func (p *pace) observe(size int, wait time.Duration, kbps int) bool {
	if size == 0 || wait >= 2*time.Second {
		*p = pace{}
	}
	if !p.started {
		p.started = size >= 4096
		return false
	}
	p.bytes += size
	p.wait += wait
	if p.bytes < paceWindow {
		return false
	}
	slow := p.wait >= 500*time.Millisecond && float64(p.bytes)*8 < float64(kbps)*1000*p.wait.Seconds()
	switchPath := slow && p.slow
	*p = pace{started: true, slow: slow}
	return switchPath
}

// Only move a live stream to an already negotiated, compatible transport
// on the same endpoint. Ordinary failure recovery can still change IPs.
func (c *Client) canMove(i int) bool {
	j := i ^ 1
	return c.usable(j) && c.ready[j].Load() && c.negotiated[j].Load() && c.Active() == i
}

func (c *Client) SlowSwitches() uint64 { return c.slowSwitches.Load() }

// PathHistory belongs to one device's transport pool. It stores no
// destinations and has no background activity. A recent slow transfer
// gives other transports a brief head start on subsequent connections.
type PathHistory struct {
	mu         sync.Mutex
	until      [4]time.Time
	startUntil [4]time.Time
	last       int
}

func (c *Client) noteSlow(i int) {
	h := c.History
	if h == nil {
		return
	}
	h.mu.Lock()
	h.until[i] = time.Now().Add(time.Minute)
	h.mu.Unlock()
}

func (c *Client) headStart(ctx context.Context, i int) {
	h := c.History
	if h == nil || c.SlowDownloadKbps <= 0 || c.BlocksOnly {
		return
	}
	h.mu.Lock()
	now := time.Now()
	delay := now.Before(h.until[i]) && !now.Before(h.until[i^1])
	h.mu.Unlock()
	if delay {
		select {
		case <-ctx.Done():
		case <-time.After(min(120*time.Millisecond, c.timeout/8)):
		}
	}
}
