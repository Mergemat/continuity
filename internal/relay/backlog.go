package relay

import (
	"context"
	"io"
	"sync"
	"time"
)

// Keep bulk writes out of the shared HTTP/2 writer when the socket
// has a backlog. TCP still governs the window for data in flight.
type backlog struct {
	busy      func() bool
	turn      chan struct{}
	minWait   time.Duration // Initial gateway RTT, set before sharing the queue.
	congested time.Time     // Last sustained socket wait, guarded by turn.

	mu        sync.Mutex
	pending   int
	yieldFrom time.Time
}

func newBacklog(unsent func() int) *backlog {
	if unsent == nil {
		return nil
	}
	return newWriteGate(func() bool { return unsent() > queuedBytes })
}

func newWriteGate(busy func() bool) *backlog {
	return &backlog{busy: busy, turn: make(chan struct{}, 1)}
}

const (
	initialBurst  = 128 << 10
	queuedBytes   = 256 << 10
	maxYield      = 250 * time.Millisecond
	sustainedWait = 32 * time.Millisecond
	openGrace     = 40 * time.Millisecond
	openRelief    = 750 * time.Millisecond
)

// Download queues and paths with a round trip longer than the
// per-record wait budget use only the original socket check.
func (q *backlog) tracksOpens() bool {
	return q != nil && q.minWait > 0 && q.minWait < maxYield
}

// The socket cannot report bytes already buffered downstream. A new
// OPEN waiting longer than a gateway round trip is a second indication
// of contention. Overlapping OPENs share one bounded interval, since
// the destination itself might be slow. Only uploads use this signal.
func (q *backlog) beginOpen(rtt time.Duration) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.pending == 0 {
		q.yieldFrom = time.Now().Add(max(openGrace, rtt+rtt/2))
	}
	q.pending++
}

func (q *backlog) endOpen() {
	q.mu.Lock()
	q.pending--
	q.mu.Unlock()
}

// Require both a sustained socket wait and a late OPEN. Time spent
// waiting behind another sender or giving an OPEN priority does not
// count as socket pressure.
func (q *backlog) shouldYield(blocked *time.Time) bool {
	// A socket wait shorter than one round trip may simply be TCP
	// waiting for acknowledgements. If a round trip cannot fit in the
	// wait budget, keep the original socket check.
	if !q.tracksOpens() {
		return q.busy()
	}
	if q.busy() {
		if blocked.IsZero() {
			*blocked = time.Now()
		} else if time.Since(*blocked) >= max(sustainedWait, q.minWait) {
			q.congested = time.Now()
		}
		return true
	}
	*blocked = time.Time{}
	if q.congested.IsZero() || time.Since(q.congested) >= openRelief {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.pending == 0 {
		return false
	}
	age := time.Since(q.yieldFrom)
	return age >= 0 && age < openRelief
}

// At most one stream per connection samples the socket. The budget includes
// waiting for other streams. After that, normal HTTP/2 backpressure applies.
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
	var blocked time.Time
	if time.Since(start) >= maxYield || !q.shouldYield(&blocked) {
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
		if left <= 0 || !q.shouldYield(&blocked) {
			return nil
		}
		delay = min(2*delay, 4*time.Millisecond, left)
		timer.Reset(delay)
	}
}

// Each TCP stream gets an initial burst before it joins the shared
// queue. Delaying a datagram can make it useless to the receiver.
func (q *backlog) reader(ctx context.Context, src io.Reader, udp bool) io.Reader {
	if q == nil || udp {
		return src
	}
	return &bulkReader{src: src, ctx: ctx, queue: q, remaining: initialBurst}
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
