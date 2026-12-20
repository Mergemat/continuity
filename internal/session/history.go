package session

import (
	"bytes"
	"io"
	"sync"
	"time"
)

// Keep only the tail needed for short interruptions. Record ordinals are
// implicit on the ordered transport. Never resend an OPEN from scratch.
const (
	historyBytes    = 4 << 20
	historyRecords  = 8192
	historyLifetime = 15 * time.Second
)

type retained struct {
	data    []byte
	expires time.Time
}
type history struct {
	mu     sync.Mutex
	tail   []retained
	held   int
	sent   uint64
	expiry *time.Timer
	closed bool
}

func (h *history) add(b []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sent++
	now := time.Now()
	h.prune(now)
	for h.held+len(b) > historyBytes || len(h.tail) >= historyRecords {
		h.drop()
	}
	deadline := now.Add(historyLifetime)
	// Coalesce timers on busy links. A batch uses its oldest deadline,
	// so a slow trickle cannot keep an earlier record recoverable.
	if n := len(h.tail); n > 0 && deadline.Sub(h.tail[n-1].expires) < 250*time.Millisecond {
		deadline = h.tail[n-1].expires
	}
	h.tail = append(h.tail, retained{bytes.Clone(b), deadline})
	h.held += len(b)
	if h.expiry == nil {
		h.expiry = time.AfterFunc(time.Until(deadline), h.expire)
	}
}

func (h *history) drop() {
	h.held -= len(h.tail[0].data)
	clear(h.tail[0].data)
	h.tail[0] = retained{}
	h.tail = h.tail[1:]
}

func (h *history) prune(now time.Time) {
	for len(h.tail) > 0 && !h.tail[0].expires.After(now) {
		h.drop()
	}
}

func (h *history) expire() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.prune(time.Now())
	if len(h.tail) > 0 {
		h.expiry.Reset(time.Until(h.tail[0].expires))
		return
	}
	h.tail = nil
	h.expiry = nil
}

func (h *history) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.expiry != nil {
		h.expiry.Stop()
		h.expiry = nil
	}
	for len(h.tail) > 0 {
		h.drop()
	}
	h.tail = nil
	h.closed = true
}

// A reconnect confirms a contiguous prefix. Discard it even if the new
// transport subsequently fails. Return only the count, never a slice that
// could keep the plaintext alive or race with expiry during a blocked write.
func (h *history) after(delivered uint64) (int, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.prune(time.Now())
	if h.closed || delivered > h.sent || h.sent-delivered > uint64(len(h.tail)) {
		return 0, false
	}
	for uint64(len(h.tail)) > h.sent-delivered {
		h.drop()
	}
	return len(h.tail), true
}

// The sole writer must finish replay before appending any new records.
// If the next ordinal expired while this socket was blocked, stop there.
func (h *history) replay(remaining int, buf []byte) []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.prune(time.Now())
	if remaining <= 0 || remaining > len(h.tail) {
		return nil
	}
	return append(buf[:0], h.tail[len(h.tail)-remaining].data...)
}

func writeAll(w io.Writer, b []byte) error {
	if n, err := w.Write(b); err != nil {
		return err
	} else if n != len(b) {
		return io.ErrShortWrite
	}
	return nil
}
