package exchange

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"time"
)

// Allow for one frame straddling a credit boundary. After a win the
// next overlap requires nearly a full credit step of local delivery.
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
	parent    context.Context
	minCursor uint64
	history   *resumeHistory
	stop      context.CancelFunc
	winner    *firstStream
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

// Called with the watchdog locked. Only the ordinary retry can change
// addresses. Speculation is limited to the same authenticated endpoint.
func (w *watchdog) hedge(now time.Time, left time.Duration) time.Duration {
	h := w.race
	if w.partial.IsZero() || !h.eligible(w.client.received.Load()) {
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
	go w.fetch(ctx, path, c.received.Load(), now)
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
	return res.TLS != nil && len(res.TLS.VerifiedChains) > 0 && (res.ProtoMajor == 2 || res.ProtoMajor == 3) && res.StatusCode == http.StatusOK && res.Header.Get(flowHeader) == flowVersion
}

type bufferedFrame struct {
	io.Reader
	io.Closer
}

func (w *watchdog) fetch(ctx context.Context, path int, pos uint64, start time.Time) {
	c, h := w.client, w.race
	keep := false
	defer func() {
		if !keep {
			h.stop()
		}
	}()
	p := c.paths[path]
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+p.Address+"/"+c.id+"/flow"+partKey(pos), nil)
	if err != nil {
		return
	}
	req.Header.Set("Cache-Control", "no-store")
	c.attempts.Add(1)
	res, err := p.Transport.RoundTrip(req)
	if err != nil {
		return
	}
	defer func() {
		if !keep {
			res.Body.Close()
		}
	}()
	if !validFlow(res) {
		return
	}
	c.confirmCredit(pos)
	// Headers, heartbeats and truncated frames cannot win. Keep the whole
	// frame for the ordinary parser, including its original length.
	var header [4]byte
	if _, err = io.ReadFull(res.Body, header[:]); err != nil {
		return
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > pageSize {
		return
	}
	frame := make([]byte, 4+n)
	copy(frame, header[:])
	if _, err = io.ReadFull(res.Body, frame[4:]); err != nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if ctx.Err() != nil || w.fired || w.last.IsZero() || !c.canMove(w.path) || c.received.Load() != pos {
		return
	}
	keep = true
	res.Body = bufferedFrame{io.MultiReader(bytes.NewReader(frame), res.Body), res.Body}
	h.winner = &firstStream{path, res, h.stop}
	if h.history != nil {
		now := time.Now()
		h.history[path] = resumeSample{at: now, cost: now.Sub(start)}
	}
	if c.TraceDownload {
		if path == w.path {
			c.timings.sameTransportWins.Add(1)
		}
		c.recordResume(path, start)
		c.hedgeWait.Store(start.Sub(w.partial).Milliseconds())
		c.hedgeRead.Store(time.Since(start).Milliseconds())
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
