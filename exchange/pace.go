package exchange

import (
	"context"
	"sync"
	"time"
)

// Require two consecutive low-rate windows. Count time spent reading
// network frames only. Ignore startup, heartbeats and sparse exchanges.
type pace struct {
	started        bool
	bytes          int
	wait           time.Duration
	slow           bool
	windows        int
	totalBytes     int64
	totalWait      time.Duration
	slowWindows    int
	trickleWindows int
}

const paceWindow = 96 << 10

func (p *pace) observe(size int, wait time.Duration, kbps int) bool {
	// Manual switching treats long pauses as new samples. For the
	// automatic policy a large complete frame still counts. Discard
	// small messages so sparse exchanges never look like bulk traffic.
	if kbps == 0 && size < 4096 {
		if size == 0 || wait >= 500*time.Millisecond {
			*p = pace{}
		}
		return false
	}
	if size == 0 || kbps > 0 && wait >= 2*time.Second {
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
	p.windows++
	p.totalBytes += int64(p.bytes)
	p.totalWait += p.wait
	if p.wait >= 2*time.Second {
		p.trickleWindows++
	} else {
		p.trickleWindows = 0
	}
	if p.wait >= 500*time.Millisecond {
		p.slowWindows++
	} else {
		p.slowWindows = 0
	}
	p.slow = slow
	p.bytes, p.wait = 0, 0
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
	bulk       [4]bulkSample
	uploads    uploadBudget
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
	if h == nil || c.BlocksOnly || ctx.Err() != nil {
		return
	}
	h.mu.Lock()
	now := time.Now()
	delay := c.SlowDownloadKbps > 0 && now.Before(h.until[i]) && !now.Before(h.until[i^1])
	if c.SlowDownloadKbps == 0 && c.usable(i^1) && h.slower(i, now) {
		delay = true
		h.bulk[i].tryPeer = false
		c.timings.bulkHeadStarts.Add(1)
	}
	h.mu.Unlock()
	if delay {
		select {
		case <-ctx.Done():
		case <-time.After(min(120*time.Millisecond, c.timeout/8)):
		}
	}
}

// One sample per pool path, never keyed by a destination. Measure whole
// windows of network reads and publish only on successful session close.
type bulkSample struct {
	at            time.Time
	kbps          float64
	slow, tryPeer bool
}

func (p *pace) sample() bulkSample {
	if p.windows < 2 {
		return bulkSample{}
	}
	return bulkSample{at: time.Now(), kbps: float64(p.totalBytes) * 8 / 1000 / max(p.totalWait, time.Microsecond).Seconds(), slow: p.slowWindows >= 2}
}

func (c *Client) rememberSuccess() {
	h := c.History
	h.mu.Lock()
	defer h.mu.Unlock()
	h.last = c.Active()
	for i, sample := range c.samples {
		if sample.at.IsZero() || !sample.at.After(h.bulk[i].at) {
			continue
		}
		sample.tryPeer = c.negotiated[i^1].Load()
		h.bulk[i] = sample
	}
}

// Called under h.mu. Give an authenticated but unmeasured peer one
// chance. A measured peer must have a substantial recent advantage.
func (h *PathHistory) slower(i int, now time.Time) bool {
	a, b := h.bulk[i], h.bulk[i^1]
	const fresh = 30 * time.Second
	if !a.slow || now.Sub(a.at) >= fresh || now.Before(h.until[i^1]) {
		return false
	}
	if now.Sub(b.at) >= fresh {
		return a.tryPeer
	}
	return b.kbps >= 1.5*a.kbps
}
