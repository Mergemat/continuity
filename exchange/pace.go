package exchange

import (
	"context"
	"sync"
	"time"
)

// Require two consecutive low-rate windows. Count time spent reading
// network frames only. Ignore startup, heartbeats and sparse exchanges.
type pace struct {
	started            bool
	bytes              int
	wait               time.Duration
	slow               bool
	burst              bool
	windows            int
	totalBytes         int64
	totalWait          time.Duration
	slowWindows        int
	trickleWindows     int
	previous, estimate time.Duration
}

const paceWindow = 96 << 10
const fastWindow = 250 * time.Millisecond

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
	// Estimate the faster of two consecutive network-only samples. A
	// peer has to beat both, including the cost of getting back in sync.
	window := p.wait * paceWindow / time.Duration(p.bytes)
	// A single burst can be buffered locally. Require two complete
	// windows of fresh delivery before treating silence as unusual.
	p.burst = p.previous > 0 && p.previous < fastWindow && window > 0 && window < fastWindow
	p.previous, p.estimate = window, min(p.previous, window)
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

// comparisonWindow returns the measured time per 96 KiB. The first
// receipt can leave after 64 KiB of slow delivery while the foreground
// completes its first window. The peer must still prove a payload lead.
func (p *pace) comparisonWindow() time.Duration {
	const slow = 1200 * time.Millisecond
	if p.bytes == 0 {
		if p.windows == 1 && p.previous >= slow {
			return p.previous
		}
		// Below a second per window we only test an advertised HTTP/2
		// preview. Give normal startup at least four full windows.
		if p.estimate >= time.Second || p.windows >= 4 && p.estimate >= 450*time.Millisecond {
			return p.estimate
		}
	} else if p.windows == 0 && p.bytes >= 2*paceWindow/3 {
		if d := p.wait * paceWindow / time.Duration(p.bytes); d >= slow {
			return min(d, 2*time.Second)
		}
	}
	return 0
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
	quickUntil time.Time
	bulk       [4]bulkSample
	live       [2]*liveWinner
	routes     routeHistory
	nextTrial  time.Time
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

// Once QUIC has confirmed a recent opening on its own, subsequent
// attempts need not wait for a silent or incompatible stream peer.
func (c *Client) waitForH2(i int) bool {
	h := c.History
	if h == nil || !c.usable(i+1) {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	return !now.Before(h.until[i+1]) && !c.slower(i+1, now) &&
		(!now.Before(h.startUntil[i]) || now.Before(h.startUntil[i+1]))
}

func (c *Client) headStart(ctx context.Context, i int) {
	h := c.History
	if h == nil || c.BlocksOnly || ctx.Err() != nil {
		return
	}
	h.mu.Lock()
	now := time.Now()
	delay := c.SlowDownloadKbps > 0 && now.Before(h.until[i]) && !now.Before(h.until[i^1])
	if c.SlowDownloadKbps == 0 && c.usable(i^1) && c.slower(i, now) {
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
	if c.PreferH2 && c.SlowDownloadKbps == 0 {
		now := time.Now()
		// If we just proved a small response can beat the HTTP/2
		// tie-break, avoid forcing its next opening onto a slower path.
		h.quickUntil = time.Time{}
		if h.last%2 == 0 && c.received.Load() < paceWindow {
			h.quickUntil = now.Add(15 * time.Second)
		}
		// A Wi-Fi handoff can leave both peers penalized. A complete
		// transfer and its final acknowledgement prove one works again.
		if now.Before(h.until[h.last]) && now.Before(h.until[h.last^1]) {
			h.until[h.last] = time.Time{}
		}
	}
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
func (c *Client) slower(i int, now time.Time) bool {
	h := c.History
	a, b := h.bulk[i], h.bulk[i^1]
	const fresh = 30 * time.Second
	if !a.slow || now.Sub(a.at) >= fresh || now.Before(h.until[i^1]) {
		return false
	}
	if now.Sub(b.at) >= fresh {
		// Don't move a new managed flow to an unmeasured QUIC path
		// after just one slow stream. Verified progress or a stall
		// still overrides this tie break.
		return a.tryPeer && (!c.PreferH2 || i%2 == 0)
	}
	return b.kbps >= 1.5*a.kbps
}

// A throughput winner may guide new openings on its own address while
// fresh bytes keep arriving. It never publishes an unfinished sample
// into bulk.
type liveWinner struct {
	path  int
	until time.Time
}

// Register the owner before reading. A superseded download can
// finish or deliver more data without ever reclaiming the slot.
func (h *PathHistory) beginWinner(path int) *liveWinner {
	w := &liveWinner{path: path}
	h.mu.Lock()
	h.live[path/2] = w
	h.mu.Unlock()
	return w
}

func (h *PathHistory) withdraw(w *liveWinner) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.live[w.path/2] == w {
		h.live[w.path/2] = nil
	}
}
