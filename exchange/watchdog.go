package exchange

import (
	"context"
	"io"
	"sync"
	"time"
)

// The second handshake often completes after the first download starts.
// Check for a usable reserve at the stall deadline instead of freezing
// that decision at request creation.
type watchdog struct {
	mu            sync.Mutex
	timer         *time.Timer
	last          time.Time
	partial       time.Time
	delivered     time.Time
	reserveUntil  time.Time
	reservePath   int
	fragmentBytes int
	slowBulk      bool
	burst         bool
	comparing     bool
	retryReceipt  uint64 // earliest cursor for one retry after a short receipt timeout
	untilCursor   uint64
	caughtUp      chan struct{}
	race          *frameRace
	fired         bool
	replaying     bool
	returned      bool // a final cursor return keeps its own deadlines even if the peer goes away
	checkUploads  bool
	interval      time.Duration
	client        *Client
	path          int
	cancel        context.CancelFunc
}

func (c *Client) watch(i int, fast bool, cancel context.CancelFunc) *watchdog {
	return c.watchRequest(i, fast, cancel, false)
}

func (c *Client) watchRequest(i int, fast bool, cancel context.CancelFunc, checkUploads bool) *watchdog {
	interval := c.timeout
	if fast && c.Stall > 0 && c.Stall < interval {
		interval = c.Stall
	}
	return c.watchInterval(i, fast, cancel, checkUploads, interval)
}

func (c *Client) watchInterval(i int, fast bool, cancel context.CancelFunc, checkUploads bool, interval time.Duration) *watchdog {
	w := &watchdog{client: c, path: i, interval: interval, cancel: cancel, checkUploads: checkUploads}
	// A retry can wait the full request timeout for the first complete
	// frame. Trickle reads must not keep an uncommitted retry alive forever.
	w.replaying = !fast && c.Stall > 0 && c.Stall < c.timeout
	w.progress()
	return w
}

// Record the return before the request goes out. The first complete
// frame still gets the normal replay budget, with no speculation.
func (w *watchdog) markReturn() {
	w.mu.Lock()
	w.returned = true
	w.mu.Unlock()
}

// A retry has the full silence deadline until its first data frame is
// committed locally. Only then can another request use the new cursor.
// A heartbeat or response header alone cannot restore the early deadline.
func (w *watchdog) enableRecovery(race *frameRace) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fired {
		return
	}
	// Initial GET headers end the wait behind queued uploads. Set the new
	// silence start under the same lock as the shorter deadline so a racing
	// tick cannot charge the header wait against the first frame.
	if w.checkUploads {
		w.checkUploads = false
		w.last = time.Now()
	}
	c := w.client
	if c.Stall > 0 && c.Stall < c.timeout {
		w.interval = c.Stall
		w.replaying = false
		if c.HedgeFrames {
			w.race = race
		}
	}
}

func (w *watchdog) progress()                    { w.mark(false, false, false) }
func (w *watchdog) advance(slowBulk, burst bool) { w.mark(slowBulk, burst, true) }

func (w *watchdog) mark(slowBulk, burst, data bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fired {
		return
	}
	w.retireHedge()
	w.partial = time.Time{}
	w.fragmentBytes = 0
	w.slowBulk, w.burst = slowBulk, burst
	w.last = time.Now()
	w.reserveUntil = time.Time{}
	w.delivered = time.Time{}
	if data {
		if w.caughtUp != nil && w.client.received.Load() >= w.untilCursor {
			close(w.caughtUp)
			w.caughtUp = nil
		}
		w.delivered = w.last
	}
	if w.timer == nil {
		w.timer = time.AfterFunc(w.interval, w.tick)
	} else {
		after := w.interval
		if w.race.eligible(w.client.received.Load()) {
			after = w.hedgeDelay()
		}
		w.timer.Reset(after)
	}
}

// The alternate has already failed to deliver a single frame in the
// full request timeout. On the one return to the previous stream, keep
// the silence deadline but allow a progressing frame twice as long to
// assemble. A trickle still cannot move this absolute deadline.
func (w *watchdog) frameLimit() time.Duration {
	if w.returned && w.fragmentBytes >= 4+1024 {
		return min(w.client.timeout, 2*w.interval)
	}
	return w.interval
}

// One frame may require many socket reads. Update the silence clock,
// but keep a fixed start for the first byte of an uncommitted frame.
// The existing timer is already scheduled no later than either deadline.
func (w *watchdog) fragment(n int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fired {
		return
	}
	now := time.Now()
	w.fragmentBytes += n
	if w.partial.IsZero() {
		w.partial = now
		// The previous wakeup may have seen silence before the
		// header arrived. Keep the early deadline for this frame.
		if w.slowBulk && w.race.eligible(w.client.received.Load()) {
			w.timer.Reset(w.hedgeDelay())
		}
	} else if (w.interval < w.client.timeout || w.replaying) && !now.Before(w.partial.Add(w.frameLimit())) && (w.returned || w.hasReserve()) {
		// A standby may have authenticated since the timer last ran.
		w.expire(true)
		return
	}
	w.last = now
}

func (w *watchdog) pause() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.retireHedge()
	w.last = time.Time{}
	w.timer.Stop()
	return w.fired
}

// A pending heartbeat GET is the regular retry sent early. It gets
// one request deadline and spends the attempted peer only if that
// deadline actually expires without progress at the same cursor.
func (w *watchdog) hasPendingPeer() bool {
	if !w.race.silentPair {
		return w.otherFamily()
	}
	// A concurrent receipt may already have selected this transport.
	// The unchanged pool and the verified peer still own this GET.
	c, i := w.client, w.reservePath
	return c.originalPool() && c.usable(i) && c.ready[i].Load() && c.negotiated[i].Load()
}

// An early response can fail before or after the ordinary stall deadline.
// Stop extending the wait as soon as its request has finished.
func (w *watchdog) finishReserve() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.reserveUntil.IsZero() && !w.last.IsZero() && !w.fired && time.Since(w.last) >= w.interval {
		if !time.Now().Before(w.reserveUntil) && w.hasPendingPeer() {
			w.race.spent = 1 << w.reservePath
		}
		w.timer.Reset(0)
	}
	w.reserveUntil = time.Time{}
}

func (w *watchdog) hasReserve() bool {
	if w.client.prefixWatch.Load() == w {
		return w.client.prefixStandby(w.path)
	}
	return w.client.hasReserve(w.path)
}
func (w *watchdog) tick() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.last.IsZero() {
		return
	}
	now := time.Now()
	// Short writes and the initial flow GET can sit behind a full upload
	// window. Keep the original start and enforce the hard deadline.
	if w.checkUploads && w.client.History != nil && w.client.History.uploads.busy() {
		w.interval = w.client.timeout
	}
	limit := w.interval
	if limit < w.client.timeout && !w.returned && !w.hasReserve() {
		// A still-borrowed authenticated exchange has a distinct pinned pool
		// for its existing same-path retry. Only shorten complete silence.
		// Do not hedge or impose a frame deadline on a progressing body.
		if w.client.replaceableOpening(w.path) {
			if left := limit - now.Sub(w.last); left > 0 {
				w.timer.Reset(left)
			} else {
				w.expire(false)
			}
			return
		}
		limit = w.client.timeout
	}
	left := limit - now.Sub(w.last)
	// The normal standby retry is already in flight. Let it use
	// its ordinary timeout from dispatch while the original can still
	// win. Never cancel and resend it just because four seconds elapsed.
	if left <= 0 && !w.reserveUntil.IsZero() && w.partial.IsZero() && w.hasPendingPeer() {
		left = w.reserveUntil.Sub(now)
		if left <= 0 {
			w.race.spent = 1 << w.reservePath
		}
	}
	if !w.partial.IsZero() && (w.returned || limit < w.client.timeout || w.replaying && w.hasReserve()) {
		frameLeft := w.frameLimit() - now.Sub(w.partial)
		if frameLeft <= 0 {
			w.expire(true)
			return
		}
		left = w.hedge(now, min(left, frameLeft))
	} else if w.partial.IsZero() && left > 0 && limit < w.client.timeout {
		left = w.missedHeartbeat(now, left)
	}
	// A callback that raced a reset must respect the newer timestamp.
	if left > 0 {
		w.timer.Reset(min(left, w.interval))
		return
	}
	w.expire(false)
}

// Called under mu. A canceled request can still return buffered bytes.
func (w *watchdog) expire(frame bool) {
	w.fired = true
	w.last = time.Time{}
	if frame && w.replaying {
		w.client.replayTimeouts.Add(1)
	} else if frame {
		w.client.frameTimeouts.Add(1)
	}
	if w.interval < w.client.timeout && (frame || w.hasReserve() || w.client.replaceableOpening(w.path)) {
		w.client.stalls.Add(1)
	}
	w.cancel()
}

type progressReader struct {
	io.Reader
	timer  *watchdog
	framed bool
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.Reader.Read(b)
	if n > 0 {
		if p.framed {
			p.timer.fragment(n)
		} else {
			p.timer.progress()
		}
	}
	return n, err
}
