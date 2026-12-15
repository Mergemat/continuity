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
	mu       sync.Mutex
	timer    *time.Timer
	last     time.Time
	interval time.Duration
	client   *Client
	path     int
	cancel   context.CancelFunc
}

func (c *Client) watch(i int, fast bool, cancel context.CancelFunc) *watchdog {
	interval := c.timeout
	if fast && c.Stall > 0 && c.Stall < interval {
		interval = c.Stall
	}
	w := &watchdog{client: c, path: i, interval: interval, cancel: cancel}
	w.progress()
	return w
}

func (w *watchdog) progress() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.last = time.Now()
	if w.timer == nil {
		w.timer = time.AfterFunc(w.interval, w.tick)
	} else {
		w.timer.Reset(w.interval)
	}
}

func (w *watchdog) pause() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.last = time.Time{}
	w.timer.Stop()
}

func (w *watchdog) tick() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.last.IsZero() {
		return
	}
	elapsed := time.Since(w.last)
	limit := w.interval
	if limit < w.client.timeout && !w.client.hasReserve(w.path) {
		limit = w.client.timeout
	}
	// A callback that raced a reset must respect the newer timestamp.
	if elapsed < limit {
		w.timer.Reset(limit - elapsed)
		return
	}
	w.last = time.Time{}
	if limit < w.client.timeout {
		w.client.stalls.Add(1)
	}
	w.cancel()
}

type progressReader struct {
	io.Reader
	timer *watchdog
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.Reader.Read(b)
	if n > 0 {
		p.timer.progress()
	}
	return n, err
}
