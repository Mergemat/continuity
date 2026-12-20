package relay

import (
	"context"
	"io"
	"time"
)

// Keep bulk writes out of the shared HTTP/2 writer while the kernel still
// has a backlog. This only looks at bytes that have not left the machine.
// Data in flight is governed by TCP, including its congestion window.
type backlog struct {
	unsent func() int
	turn   chan struct{}
}

func newBacklog(unsent func() int) *backlog {
	if unsent == nil {
		return nil
	}
	return &backlog{unsent: unsent, turn: make(chan struct{}, 1)}
}

const (
	initialBurst = 32 << 10
	queuedBytes  = 8 << 10
	maxYield     = 250 * time.Millisecond
)

// At most one stream per connection samples the socket. The budget includes
// waiting for other downloads. After that, normal HTTP/2 backpressure applies.
func (q *backlog) yield(ctx context.Context) error {
	start := time.Now()
	select {
	case q.turn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-q.turn }()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if time.Since(start) >= maxYield || q.unsent() <= queuedBytes {
		return nil
	}
	delay := 250 * time.Microsecond
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
		left := maxYield - time.Since(start)
		if left <= 0 || q.unsent() <= queuedBytes {
			return nil
		}
		delay = min(2*delay, 4*time.Millisecond, left)
		timer.Reset(delay)
	}
}

type bulkReader struct {
	src       io.Reader
	ctx       context.Context
	queue     *backlog
	remaining int
}

// Read first so a quiet stream never waits on the socket or holds a turn.
// Keep the record intact until the connection has room for it.
func (b *bulkReader) Read(p []byte) (int, error) {
	n, err := b.src.Read(p)
	if n <= b.remaining {
		b.remaining -= n
	} else {
		b.remaining = 0
		if e := b.queue.yield(b.ctx); e != nil {
			return 0, e
		}
	}
	return n, err
}
