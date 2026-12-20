package session

import (
	"bytes"
	"io"
	"sync"
	"time"
)

// Retain just the recent tail of complete records in memory. The ordinal
// is implicit on the ordered transport. No per-packet ACK or extra socket
// is needed. A missing prefix is terminal: never repeat an OPEN from zero.
const (
	historyBytes   = 4 << 20
	historyRecords = 8192
	historyIdle    = 15 * time.Second
)

type history struct {
	mu     sync.Mutex
	tail   [][]byte
	held   int
	sent   uint64
	last   time.Time
	expiry *time.Timer
	closed bool
}

func (h *history) add(b []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sent++
	h.last = time.Now()
	if h.expiry == nil {
		h.expiry = time.AfterFunc(historyIdle, h.expire)
	}
	for h.held+len(b) > historyBytes || len(h.tail) >= historyRecords {
		h.drop()
	}
	// Do not retain spare capacity or bytes of unrelated records.
	h.tail = append(h.tail, bytes.Clone(b))
	h.held += len(b)
}

func (h *history) drop() {
	h.held -= len(h.tail[0])
	h.tail[0] = nil
	h.tail = h.tail[1:]
}

func (h *history) expire() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	if left := time.Until(h.last.Add(historyIdle)); left > 0 {
		h.expiry.Reset(left)
		return
	}
	h.tail = nil
	h.held = 0
	h.expiry = nil
}

func (h *history) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.expiry != nil {
		h.expiry.Stop()
	}
	h.tail = nil
	h.held = 0
	h.closed = true
}

// A reconnect confirms a contiguous prefix. Discard it even if this
// replacement subsequently fails. Stale acknowledgments are rejected.
// No write is in progress while a replacement acquires this snapshot.
func (h *history) after(delivered uint64) ([][]byte, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || delivered > h.sent || h.sent-delivered > uint64(len(h.tail)) {
		return nil, false
	}
	for uint64(len(h.tail)) > h.sent-delivered {
		h.drop()
	}
	return h.tail, true
}

func writeAll(w io.Writer, b []byte) error {
	if n, err := w.Write(b); err != nil {
		return err
	} else if n != len(b) {
		return io.ErrShortWrite
	}
	return nil
}
