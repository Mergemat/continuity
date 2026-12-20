package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"
)

func TestBulkYieldsOnlyAfterBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		if newBacklog(nil) != nil {
			t.Fatal("queued a transport with no socket telemetry")
		}
		source := bytes.Repeat([]byte("ab"), initialBurst)
		start := time.Now()
		polls := 0
		q := newBacklog(func() int {
			polls++
			if time.Since(start) < time.Millisecond {
				return queuedBytes + 1
			}
			return queuedBytes
		})
		r := &bulkReader{src: bytes.NewReader(source), queue: q, ctx: t.Context(), remaining: initialBurst}
		out := make([]byte, len(source))
		if _, err := io.ReadFull(r, out[:initialBurst]); err != nil || polls != 0 {
			t.Fatal("delayed a short response", err)
		}
		if _, err := io.ReadFull(r, out[initialBurst:]); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d < time.Millisecond || d > 3*time.Millisecond || !bytes.Equal(out, source) {
			t.Fatalf("bad delivery after %v", d)
		}
		before := polls
		if n, err := r.Read(out); n != 0 || err != io.EOF || polls != before {
			t.Fatal("delayed EOF")
		}
	})
}

func TestBulkSharesWaitBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		polls := 0
		q := newBacklog(func() int { polls++; return queuedBytes + 1 })
		done := make(chan error, 128)
		start := time.Now()
		for range cap(done) {
			go func() { done <- q.yield(t.Context()) }()
		}
		for range cap(done) {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		if d := time.Since(start); d != maxYield || polls < 1 || polls > 80 {
			t.Fatalf("128 blocked streams took %s and made %d checks", d, polls)
		}
	})
}

func TestBulkCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newBacklog(func() int { return queuedBytes + 1 })
		first, a := context.WithCancel(t.Context())
		defer a()
		other, b := context.WithCancel(t.Context())
		defer b()
		done := make(chan error, 2)
		start := time.Now()
		go func() { done <- q.yield(first) }()
		synctest.Wait()
		go func() { done <- q.yield(other) }()
		synctest.Wait()
		for _, cancel := range []context.CancelFunc{b, a} {
			cancel()
			if !errors.Is(<-done, context.Canceled) {
				t.Fatal("did not cancel")
			}
		}
		if time.Since(start) != 0 || len(q.turn) != 0 {
			t.Fatal("left a timer or held the queue")
		}
	})
}
