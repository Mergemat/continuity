package exchange

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"time"
)

// A hedged GET reads from the last committed cursor. It never writes
// locally, acknowledges new data or changes the selected path. The main
// download goroutine owns the winner after the watchdog has stopped.
type frameRace struct {
	parent context.Context
	stop   context.CancelFunc
	winner *firstStream
}

// Called with the watchdog locked. Only the ordinary retry can change
// addresses. Speculation is limited to the same authenticated endpoint.
func (w *watchdog) hedge(now time.Time, left time.Duration) time.Duration {
	h := w.race
	if h == nil || h.stop != nil || w.partial.IsZero() || w.client.received.Load() == 0 {
		return left
	}
	due := w.interval/2 - now.Sub(w.partial)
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
	go w.fetch(ctx, w.path^1, c.received.Load(), now)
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
	if c.TraceDownload {
		c.hedgeWait.Store(start.Sub(w.partial).Milliseconds())
		c.hedgeRead.Store(time.Since(start).Milliseconds())
	}
	c.hedgeWins.Add(1)
	w.fired = true
	w.last = time.Time{}
	w.cancel()
}

// FrameHedges reports speculative requests and accepted replacement
// streams. Timings are populated only for a winner with tracing enabled.
func (c *Client) FrameHedges() (attempts, wins uint64, waitMs, readMs int64) {
	return c.frameHedges.Load(), c.hedgeWins.Load(), c.hedgeWait.Load(), c.hedgeRead.Load()
}
