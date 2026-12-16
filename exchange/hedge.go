package exchange

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strconv"
	"time"
)

// Allow for one frame straddling a credit boundary. Consecutive overlap
// cursors must be separated by nearly a full credit step of local delivery.
const hedgeSpacing = ackStep - pageSize

// Keep samples inside one download. Only complete winning reads qualify.
// Prefer the other transport unless both have won recently and using it
// would cost at least a quarter of the deadline and twice as much time.
type resumeSample struct {
	at   time.Time
	cost time.Duration
}
type resumeHistory [4]resumeSample

func (s *resumeHistory) choose(path int, now time.Time, limit time.Duration) int {
	if s != nil {
		a, b := s[path], s[path^1]
		if now.Sub(a.at) < 30*time.Second && now.Sub(b.at) < 30*time.Second &&
			b.cost >= limit/4 && b.cost >= 2*a.cost {
			return path
		}
	}
	return path ^ 1
}

// A hedged GET reads from the last committed cursor. It never writes
// locally, acknowledges new data or changes the selected path. The main
// download goroutine owns the winner after the watchdog has stopped.
type frameRace struct {
	partial    bool // received some but not all bytes of a data payload
	timedOut   bool // request watchdog fired without a winning stream
	returned   bool // resumed the working path after both carriers timed out
	reserved   bool
	silentPair bool // pending heartbeat recovery on the same pinned address
	parent     context.Context
	minCursor  uint64
	history    *resumeHistory
	stop       context.CancelFunc
	trialStop  context.CancelFunc
	winner     *firstStream
	reattached *firstStream
	spent      attempts
}

// Zero disables speculation for the remainder of this download.
func (h *frameRace) eligible(pos uint64) bool {
	return h != nil && h.stop == nil && h.minCursor != 0 && pos >= h.minCursor
}

// Sustained slow delivery can advance the first race. After a win,
// only small fragments get an earlier start on later races.
func (w *watchdog) hedgeDelay() time.Duration {
	if w.slowBulk {
		return w.interval / 8
	}
	if w.race.minCursor > 1 && w.fragmentBytes < 1024 {
		return w.interval / 4
	}
	return w.interval / 2
}

// Data delivery arms a single early cursor GET if the next two-second
// heartbeat is overdue. A heartbeat, headers or idle time alone never
// arm it. An active comparison or any prior overlapping GET excludes it.
// A completed receipt by itself has not used that GET.
func (w *watchdog) missedHeartbeat(now time.Time, left time.Duration) time.Duration {
	c, h := w.client, w.race
	if w.delivered.IsZero() || w.comparing || w.interval != 4*time.Second || !c.PreferH2 ||
		!h.eligible(c.received.Load()) || c.frameHedges.Load() != 0 ||
		h.parent.Err() != nil {
		return left
	}
	delay, peer := 2950*time.Millisecond, w.path^2
	if !w.otherFamily() {
		// A fast download on a single pinned address has missed a
		// heartbeat. Use the ordinary alternate GET once. The first
		// path remains valid until the reserve delivers a complete frame.
		if !w.burst || w.returned || len(c.paths) != 2 || c.paths[0].Address != c.paths[1].Address ||
			c.History == nil || c.History.uploads.busy() || c.SlowDownloadKbps != 0 ||
			c.stalls.Load() != 0 || !c.canMove(w.path) || !c.originalPool() {
			return left
		}
		delay, peer = 2250*time.Millisecond, w.path^1
	}
	if due := delay - now.Sub(w.delivered); due > 0 {
		return min(left, due)
	}
	h.silentPair = peer == w.path^1
	// An HTTP/2 retry would queue behind the same TCP stream. Keep
	// its original GET alive, as for an alternate address. A QUIC
	// attempt on this address may resume on an independent stream.
	if !h.silentPair || peer == 1 {
		w.reservePath = peer
		w.reserveUntil = now.Add(c.timeout)
	}
	ctx, cancel := context.WithCancel(h.parent)
	h.stop = cancel
	c.frameHedges.Add(1)
	go w.fetch(ctx, cancel, peer, c.received.Load(), now, 0)
	return left
}

// The paired address of this pinned gateway must already have negotiated
// byte-cursor recovery over the same transport. Recheck before adoption.
func (w *watchdog) otherFamily() bool {
	c, i := w.client, w.path^2
	return len(c.paths) == 4 && c.Active() == w.path && c.Streaming() && c.usable(i) && c.ready[i].Load() && c.negotiated[i].Load()
}

// Partial frames only overlap on the current address.
func (w *watchdog) hedge(now time.Time, left time.Duration) time.Duration {
	h := w.race
	if w.comparing || w.partial.IsZero() || !h.eligible(w.client.received.Load()) {
		return left
	}
	due := w.hedgeDelay() - now.Sub(w.partial)
	if due > 0 {
		return min(left, due)
	}
	c := w.client
	if !c.canMove(w.path) {
		return left
	}
	ctx, cancel := context.WithCancel(h.parent)
	h.stop = cancel
	c.frameHedges.Add(1)
	if w.slowBulk {
		c.timings.bulkHedges.Add(1)
	}
	path := h.history.choose(w.path, now, w.interval)
	go w.fetch(ctx, cancel, path, c.received.Load(), now, 0)
	return left
}

// Called with the watchdog locked before accepting a frame or returning
// from receive. Only a winning stream keeps its own cancellation handle.
func (w *watchdog) retireHedge() {
	if h := w.race; h != nil && h.stop != nil && h.winner == nil {
		h.stop()
	}
}

func validFlow(res *http.Response) bool {
	return len(res.Header.Values(offsetHeader)) == 0 && res.TLS != nil && len(res.TLS.VerifiedChains) > 0 && (res.ProtoMajor == 2 || res.ProtoMajor == 3) && res.StatusCode == http.StatusOK && exact(res.Header, flowHeader, flowVersion)
}

type bufferedFrame struct {
	io.Reader
	io.Closer
}

func (w *watchdog) fetch(ctx context.Context, cancel context.CancelFunc, path int, pos uint64, start time.Time, estimate time.Duration) {
	c, h := w.client, w.race
	limit := min(estimate*3/4, 2*time.Second)
	other := path == w.path^2
	reserve := other || limit == 0 && h.silentPair && path == 1
	keep := false
	defer func() {
		if !keep {
			cancel()
			if limit > 0 {
				// A failed speed trial must not consume the only hedge for
				// a later partial-frame stall. Never run both in parallel.
				w.mu.Lock()
				w.comparing = false
				if !w.last.IsZero() && !w.partial.IsZero() {
					w.timer.Reset(0)
				}
				w.mu.Unlock()
			}
		}
	}()
	var timeout *time.Timer
	var shift uint64
	measured := estimate
	if limit > 0 {
		sent := time.Now()
		cursor, ok := w.checkPeer(ctx, path, pos, measured, sent)
		if !ok {
			return
		}
		pos, start = cursor, time.Now()
		// A cold HTTP/2 stream can spend most of a slow window
		// duplicating the foreground's progress. Keep using an advertised
		// offset past one second if at least two pages would overlap.
		const rampWindow = 1500 * time.Millisecond
		gap := previewOffset(start.Sub(sent), measured)
		if measured < time.Second || (measured < rampWindow && gap >= 2*pageSize &&
			path%2 == 1 && c.canPreview[path].Load()) {
			shift = gap
			estimate = rampWindow
			limit = 3 * estimate / 4
		}
		timeout = time.AfterFunc(limit, cancel)
		defer timeout.Stop()
	}
	// Retire an unsuccessful reserve before closing its response.
	// Slow transport cleanup is not evidence of a second path timeout.
	var body io.Closer
	defer func() {
		if reserve {
			w.finishReserve()
		}
		if !keep && body != nil {
			body.Close()
		}
	}()
	p := c.route(path)
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+p.Address+"/"+c.id+"/flow"+partKey(pos), nil)
	if err != nil {
		return
	}
	req.Header.Set("Cache-Control", "no-store")
	if limit > 0 {
		c.frameHedges.Add(1)
		c.timings.bulkHedges.Add(1)
		if path%2 == 1 {
			req.Header.Set(previewHeader, "1")
			if shift != 0 {
				req.Header.Set(offsetHeader, strconv.FormatUint(shift, 10))
			}
		}
	}
	c.attempts.Add(1)
	res, err := p.Transport.RoundTrip(req)
	if err != nil {
		return
	}
	body = res.Body
	if shift != 0 {
		if !exact(res.Header, offsetHeader, strconv.FormatUint(shift, 10)) {
			return
		}
		// Consume the marker here. receive only accepts contiguous
		// streams and the winner will be reframed at its actual cursor.
		res.Header.Del(offsetHeader)
	}
	if !validFlow(res) || (other || limit > 0 || h.silentPair) && res.ProtoMajor != 3-path%2 {
		return
	}
	c.confirmCredit(pos)
	if shift != 0 {
		c.previewed.Store(int32(path + 1))
	}
	pos += shift
	// Headers, heartbeats and truncated frames cannot win.
	var data []byte
	headers := time.Since(start)
	ramp := limit > 0 && path%2 == 1 && res.ProtoMajor == 2 && headers <= 750*time.Millisecond
	if ramp {
		p := h2Trial{start: start, window: estimate, limit: limit, timer: timeout,
			headers: headers, client: c, cursor: pos, shifted: shift != 0}
		// The first frame may arrive coalesced after several RTTs.
		p.pageBy = min(limit, headers+estimate/3, 850*time.Millisecond)
		if !p.arm(max(p.pageBy, min(4*headers, time.Second))) {
			return
		}
		data = readTrial(res.Body, true, &p)
		if shift != 0 && !p.faster(len(data), measured, time.Since(start)) {
			return
		}
		if len(data) >= paceWindow {
			limit = p.limit
		}
	} else if shift != 0 {
		return
	} else {
		data = trialPayload(res.Body, limit > 0)
	}
	if len(data) == 0 || shift != 0 && !w.waitForCursor(ctx, pos) {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if ctx.Err() != nil || w.fired || w.last.IsZero() || c.received.Load() < pos {
		return
	}
	if reserve {
		if !w.hasPendingPeer() || !time.Now().Before(w.reserveUntil) {
			return
		}
	} else if !c.canMove(w.path) || limit == 0 && h.silentPair && !c.originalPool() {
		return
	}
	// The foreground may have committed more bytes during a throughput
	// comparison. Never redeliver them. Check progress under the same
	// lock used to pause the watchdog before a local write.
	delivered := c.received.Load() - pos
	ended := limit > 0 && (len(data) < paceWindow || shift == 0 && ramp && len(data) <= 2*paceWindow)
	if limit > 0 {
		// Count in-flight payload for the speed test only. Discard
		// exactly the committed prefix when transferring ownership.
		progress := delivered + uint64(max(0, w.fragmentBytes-4))
		ahead := uint64(len(data)) / 2
		if len(data) < paceWindow {
			limit = limit * time.Duration(len(data)) / paceWindow
		} else if ramp {
			// Relax the 2x lead only after a substantial second sample.
			if len(data) >= 3*paceWindow/2 {
				ahead = uint64(len(data)) * 2 / 3
			}
			if ended {
				limit = min(limit, 2*estimate*time.Duration(len(data))/(3*paceWindow))
			}
		}
		if progress > ahead || time.Since(start) >= limit || !timeout.Stop() {
			return
		}
	} else if delivered != 0 {
		return
	}
	frame := trialFrames(data[delivered:], ended)
	keep = true
	res.Body = bufferedFrame{io.MultiReader(bytes.NewReader(frame), res.Body), res.Body}
	h.winner = &firstStream{path: path, response: res, cancel: cancel, staged: len(data) - int(delivered)}
	if limit > 0 {
		// Use one observed cursor round trip. Bound the estimate in
		// case headers themselves sat behind a backlog.
		h.winner.trialRTT = max(time.Nanosecond, min(headers, 450*time.Millisecond))
		if shift != 0 {
			h.winner.rollbackAfter = 3 * measured / 2
		}
		c.timings.speedWins.Add(1)
	}
	// Count the bytes that the original stream committed while the
	// trial ran. They already separate the next GET from this cursor.
	h.minCursor = pos + hedgeSpacing
	if h.history != nil {
		now := time.Now()
		h.history[path] = resumeSample{at: now, cost: now.Sub(start)}
	}
	if c.TraceDownload {
		if path == w.path {
			c.timings.sameTransportWins.Add(1)
		}
		c.recordResume(path, start)
		if limit > 0 {
			c.hedgeWait.Store(0)
		} else if reserve || h.silentPair {
			c.hedgeWait.Store(start.Sub(w.delivered).Milliseconds())
		} else {
			c.hedgeWait.Store(start.Sub(w.partial).Milliseconds())
		}
		c.hedgeRead.Store(time.Since(start).Milliseconds())
	}
	// Only a winning throughput trial against a slow managed HTTP/2
	// body qualifies its carrier. Silence alone is insufficient.
	if limit > 0 && len(data) >= paceWindow && c.PreferH2 && c.SlowDownloadKbps == 0 &&
		res.ProtoMajor == 3 && w.path%2 == 1 && path == w.path^1 && p.Address == c.paths[w.path].Address {
		if old, ok := c.paths[w.path].Transport.(interface{ SlowCarrier() }); ok {
			old.SlowCarrier()
		}
	}
	c.hedgeWins.Add(1)
	w.fired = true
	w.last = time.Time{}
	w.cancel()
}

// FrameHedges reports speculative requests and accepted replacement
// streams. Timings are populated only for the latest winner with tracing enabled.
func (c *Client) FrameHedges() (attempts, wins uint64, waitMs, readMs int64) {
	return c.frameHedges.Load(), c.hedgeWins.Load(), c.hedgeWait.Load(), c.hedgeRead.Load()
}
