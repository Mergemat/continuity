package exchange

import (
	"container/list"
	"context"
	"sync"
	"time"
)

const (
	uploadFloor   = 8 << 10
	uploadGrowth  = 3
	initialUpload = window * uploadFloor
	uploadStart   = 32 << 10
)

// The application can fill a transport's write buffers well before any
// of those bytes arrive. Grow only from a complete, acknowledged part.
// A full window at the observed single-part rate must fit the deadline.
func (c *Client) nextPart(size, capacity int, elapsed time.Duration) int {
	switch {
	case elapsed > min(c.timeout/6, 2*time.Second):
		return max(uploadFloor, capacity/2)
	case size == capacity && elapsed < min(c.timeout/(window*uploadGrowth), 500*time.Millisecond):
		return min(chunk, capacity*uploadGrowth)
	}
	return capacity
}

// One uplink per transport pool. Acquire in each session's upload order,
// before starting PUT deadlines. Out-of-order admission can deadlock:
// the gateway cannot acknowledge a later part until its predecessor arrives.
type uploadBudget struct {
	mu          sync.Mutex
	waiting     list.List
	used, limit int
	last        time.Time
	recent      [window]uploadSample
	next        int
}

type uploadSample struct {
	start time.Time
	size  int
}

type admission struct {
	bytes int
	ready chan struct{}
}

// A new flow on a quiet pool must earn its own allowance. Also expire
// estimates after a gap within an existing flow. A busy uplink keeps
// using confirmed receipts even when those receipts take several seconds.
func (q *uploadBudget) refresh(first bool) {
	if q.limit == 0 || q.used == 0 && (first || time.Since(q.last) >= 500*time.Millisecond) {
		q.limit = initialUpload
		clear(q.recent[:])
	}
}

// The replay window is a count, not a requirement to divide every
// byte allowance eight ways. Permit a pair of full reads when the
// budget would otherwise leave a high-latency link idle. Every actual
// dispatch still acquires its own bytes from the shared queue.
func readLimit(perSlot int) int {
	return min(chunk, perSlot*(window/2))
}

// Reuse recent capacity cautiously. A slow link can replace a fast one
// between two requests. Also respect a concurrent session's backoff.
func (q *uploadBudget) part(capacity int) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.refresh(false)
	return min(capacity, q.limit/window)
}

// On a high-RTT path even tiny parts can take over 500 ms. Estimate
// aggregate throughput from at most eight successful receipts, including
// the full wait from the earliest dispatch. Count each byte once, even
// when the requests overlap. Allow at most four seconds of measured work.
func (q *uploadBudget) observe(n int, start time.Time, timeout time.Duration) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	if n > q.limit {
		// A read from before a reduction is running alone. Do not let
		// it immediately undo the lower budget for all other clients.
		return uploadFloor
	}
	q.recent[q.next] = uploadSample{start, n}
	q.next = (q.next + 1) % window
	// At the initial allowance, a fresh 32 KiB receipt can prove
	// recovery if eight such transfers would fit the deadline.
	// Discard both the time and the bytes of older samples together.
	now := time.Now()
	horizon := min(timeout/3, 4*time.Second)
	recovered := q.limit == initialUpload && n >= uploadStart && now.Sub(start) < min(timeout/window, horizon)
	bytes := 0
	for i, s := range q.recent {
		if s.size == 0 {
			continue
		}
		if recovered && now.Sub(s.start) > horizon {
			q.recent[i] = uploadSample{}
			continue
		}
		if s.start.Before(start) {
			start = s.start
		}
		bytes += s.size
	}
	duration := max(now.Sub(start), time.Microsecond)
	budget := float64(bytes) * float64(horizon) / float64(duration)
	full := min(float64(window*chunk), budget)
	q.limit = max(q.limit, int(full)/uploadFloor*uploadFloor)
	return q.limit / window
}

func (q *uploadBudget) busy() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.used > uploadFloor || q.waiting.Len() > 0
}

// Admission may shorten a stale read. Both Read and the FIFO wait
// can outlive the capacity estimate that sized the source buffer.
func (q *uploadBudget) admit(ctx context.Context, n int, first bool) (int, error) {
	if err := context.Cause(ctx); err != nil {
		return 0, err
	}
	q.mu.Lock()
	q.refresh(first)
	n = min(n, q.limit)
	if q.waiting.Len() == 0 && q.used+n <= q.limit {
		q.used += n
		q.mu.Unlock()
		return n, nil
	}
	w := &admission{n, make(chan struct{})}
	elem := q.waiting.PushBack(w)
	q.mu.Unlock()
	select {
	case <-w.ready:
		return w.bytes, nil
	case <-ctx.Done():
		q.mu.Lock()
		select {
		case <-w.ready:
			q.used -= w.bytes
		default:
			q.waiting.Remove(elem)
		}
		q.wake()
		q.mu.Unlock()
		return 0, context.Cause(ctx)
	}
}

func (q *uploadBudget) complete(n, capacity, target int, publish func()) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.used -= n
	q.last = time.Now()
	if target < capacity {
		if q.limit > window*target {
			q.limit = window * target
			clear(q.recent[:])
		}
	} else if target > capacity && capacity <= q.limit/window {
		q.limit = max(q.limit, window*target)
	}
	// An admitted sender may size its next read immediately. Publish
	// this receipt to its one-slot channel before waking the queue.
	publish()
	q.wake()
}

// Never pass a waiting large part with a stream of small ones.
func (q *uploadBudget) wake() {
	for q.waiting.Len() > 0 {
		head := q.waiting.Front()
		w := head.Value.(*admission)
		w.bytes = min(w.bytes, q.limit)
		if q.used+w.bytes > q.limit {
			return
		}
		q.used += w.bytes
		q.waiting.Remove(head)
		close(w.ready)
	}
}
