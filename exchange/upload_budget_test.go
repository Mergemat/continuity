package exchange

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

// The ordinary FIFO fixtures request amounts that fit the budget.
func (q *uploadBudget) acquire(ctx context.Context, n int, first bool) error {
	got, err := q.admit(ctx, n, first)
	if err == nil && got != n {
		return errors.New("unexpected partial admission")
	}
	return err
}

func (q *uploadBudget) release(n, capacity, target int) {
	q.complete(n, capacity, target, func() {})
}

func queueUploadBytes(q *uploadBudget, ctx context.Context, n int) <-chan error {
	done := make(chan error, 1)
	go func() { done <- q.acquire(ctx, n, false) }()
	synctest.Wait()
	return done
}

func checkUploadBudget(t *testing.T, q *uploadBudget, used, waiting int) {
	t.Helper()
	synctest.Wait()
	if q.used != used || q.waiting.Len() != waiting {
		t.Fatalf("used=%d queued=%d, want %d and %d", q.used, q.waiting.Len(), used, waiting)
	}
}

func TestUploadBudgetReceiptBeforeAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var q uploadBudget
		if err := q.acquire(t.Context(), initialUpload, true); err != nil {
			t.Fatal(err)
		}
		next := queueUploadBytes(&q, t.Context(), uploadStart)
		checkUploadBudget(t, &q, initialUpload, 1)
		ready := q.waiting.Front().Value.(*admission).ready
		published := false
		q.complete(initialUpload, uploadStart, uploadStart/2, func() {
			published = true
			select {
			case <-ready:
				t.Error("admitted next part before publishing receipt")
			default:
			}
		})
		if !published || <-next != nil {
			t.Fatal("lost receipt or admission")
		}
		q.release(uploadStart, uploadStart, uploadStart)
		checkUploadBudget(t, &q, 0, 0)
	})
}

func TestUploadBudgetFIFO(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var q uploadBudget
		ctx := t.Context()
		const u = uploadFloor
		const held = initialUpload - 2*u
		if q.acquire(ctx, held, false) != nil || q.acquire(ctx, u, false) != nil {
			t.Fatal("initial admission")
		}
		// A smaller newcomer fits, but must not pass the earlier large part.
		head := queueUploadBytes(&q, ctx, 2*u)
		tail := queueUploadBytes(&q, ctx, u)
		checkUploadBudget(t, &q, held+u, 2)
		q.release(u, u, u)
		checkUploadBudget(t, &q, initialUpload, 1)
		if <-head != nil || len(tail) != 0 {
			t.Fatal("admitted out of order")
		}
		q.release(2*u, 2*u, 2*u)
		checkUploadBudget(t, &q, held+u, 0)
		if <-tail != nil {
			t.Fatal("missed follower")
		}
		q.release(u, u, u)
		q.release(held, held, held)
		checkUploadBudget(t, &q, 0, 0)
	})
}

func TestUploadBudgetCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var q uploadBudget
		cause := errors.New("session stopped")
		ctx, cancel := context.WithCancelCause(t.Context())
		const held = initialUpload - uploadFloor
		if q.acquire(t.Context(), held, false) != nil {
			t.Fatal("initial admission")
		}
		head := queueUploadBytes(&q, ctx, initialUpload)
		tail := queueUploadBytes(&q, t.Context(), uploadFloor)
		checkUploadBudget(t, &q, held, 2)
		cancel(cause)
		checkUploadBudget(t, &q, initialUpload, 0)
		if <-head != cause || <-tail != nil {
			t.Fatal("cancel did not wake next waiter")
		}
		q.release(held, held, held)
		q.release(uploadFloor, uploadFloor, uploadFloor)
		if q.acquire(ctx, uploadFloor, false) != cause {
			t.Fatal("admitted canceled upload")
		}
		checkUploadBudget(t, &q, 0, 0)

		// Either side can win. The grant must be released exactly once.
		for i := range 32 {
			if q.acquire(t.Context(), initialUpload, false) != nil {
				t.Fatal("initial admission")
			}
			ctx, cancel := context.WithCancelCause(t.Context())
			head := queueUploadBytes(&q, ctx, initialUpload)
			tail := queueUploadBytes(&q, t.Context(), initialUpload)
			if i%2 == 0 {
				cancel(cause)
			} else {
				go cancel(cause)
			}
			q.release(initialUpload, initialUpload, initialUpload)
			switch err := <-head; err {
			case nil:
				q.release(initialUpload, initialUpload, initialUpload)
			case cause:
			default:
				t.Fatal(err)
			}
			checkUploadBudget(t, &q, initialUpload, 0)
			if <-tail != nil {
				t.Fatal("lost grant")
			}
			q.release(initialUpload, initialUpload, initialUpload)
			checkUploadBudget(t, &q, 0, 0)
		}
	})
}

func TestUploadBudgetBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var q uploadBudget
		ctx := t.Context()
		const u = uploadFloor
		const wide = u * uploadGrowth * uploadGrowth
		for _, n := range []int{u, u * uploadGrowth} {
			if q.acquire(ctx, n, false) != nil {
				t.Fatal("initial admission")
			}
			q.release(n, n, n*uploadGrowth)
		}
		time.Sleep(499 * time.Millisecond)
		if q.part(chunk) != wide || q.acquire(ctx, u, false) != nil || q.acquire(ctx, wide, false) != nil {
			t.Fatal("recent capacity lost")
		}
		time.Sleep(2 * time.Second)
		if q.part(chunk) != wide {
			t.Fatal("reset during an active upload")
		}
		// A slow acknowledgment reduces the limit after another client
		// has already read a part larger than the new limit.
		q.release(wide, wide, u)
		stale := make(chan int, 1)
		go func() {
			got, err := q.admit(ctx, wide, false)
			if err != nil {
				got = 0
			}
			stale <- got
		}()
		synctest.Wait()
		next := queueUploadBytes(&q, ctx, u)
		checkUploadBudget(t, &q, u, 2)
		q.release(u, u, u)
		checkUploadBudget(t, &q, initialUpload, 1)
		if <-stale != initialUpload || len(next) != 0 {
			t.Fatal("stale read did not respect backoff")
		}
		q.release(initialUpload, wide, chunk)
		checkUploadBudget(t, &q, u, 0)
		if <-next != nil || q.part(chunk) != u {
			t.Fatal("stale completion undid backoff")
		}
		q.release(u, u, u*uploadGrowth)
		if q.part(chunk) != u*uploadGrowth {
			t.Fatal("did not regrow")
		}
		time.Sleep(500 * time.Millisecond)
		if q.part(chunk) != u {
			t.Fatal("idle budget did not reset")
		}
	})
}

func TestUploadBudgetFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := new(PathHistory)
		fail := make(chan struct{})
		start := func(history *PathHistory, blocked bool) <-chan error {
			p := Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				defer r.Body.Close()
				if blocked {
					<-fail
					return nil, errRejected
				}
				return &http.Response{StatusCode: 204, ProtoMajor: 2, TLS: testState(), Body: http.NoBody}, nil
			})}
			c := NewClient([2]Path{p, p}, 12*time.Second)
			c.History = history
			done := make(chan error, 1)
			go func() {
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				done <- c.upload(ctx, &memory{src: bytes.NewReader(make([]byte, initialUpload))}, cancel, 0)
			}()
			synctest.Wait()
			return done
		}
		failing := start(h, true)
		waiting := start(h, false)
		checkUploadBudget(t, &h.uploads, initialUpload, 1)
		if err := <-start(new(PathHistory), false); err != nil {
			t.Fatal(err)
		}
		if len(waiting) != 0 {
			t.Fatal("shared pool bypassed limit")
		}
		close(fail)
		if !errors.Is(<-failing, errRejected) || <-waiting != nil {
			t.Fatal("failed PUT stranded a different session")
		}
		checkUploadBudget(t, &h.uploads, 0, 0)
	})
}

// A session can wait for its turn longer than an individual PUT deadline.
// An unrelated short message and its EOF must still pass immediately.
func TestUploadQueueTiming(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := new(PathHistory)
		q := &h.uploads
		if err := q.acquire(t.Context(), initialUpload, false); err != nil {
			t.Fatal(err)
		}
		p := Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			defer r.Body.Close()
			return &http.Response{StatusCode: 204, ProtoMajor: 2, TLS: testState(), Body: http.NoBody}, nil
		})}
		send := func(n int) (*Client, <-chan error) {
			c := NewClient([2]Path{p, p}, 12*time.Second)
			c.History = h
			c.TraceDownload = true
			done := make(chan error, 1)
			go func() {
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				done <- c.upload(ctx, &memory{src: bytes.NewReader(make([]byte, n))}, cancel, 0)
			}()
			synctest.Wait()
			return c, done
		}
		c, bulk := send(uploadStart)
		checkUploadBudget(t, q, initialUpload, 1)
		time.Sleep(14 * time.Second)
		if n, _ := c.Counts(); n != 0 {
			t.Fatal("PUT started before admission")
		}
		interactive, tiny := send(1024)
		if len(tiny) == 0 || <-tiny != nil || interactive.UploadQueueWait() != 0 {
			t.Fatal("isolated message blocked")
		}
		q.release(initialUpload, uploadStart, uploadStart)
		if err := <-bulk; err != nil || c.UploadQueueWait() != 14000 {
			t.Fatal("bad upload queue timing", c.UploadQueueWait(), err)
		}
		checkUploadBudget(t, q, 0, 0)
	})
}

// A high latency link can support useful throughput even if none of
// these individual receipts passes the fast 500 ms growth threshold.
func TestUploadBudgetRate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var q uploadBudget
		for range 2 {
			if err := q.acquire(t.Context(), uploadStart, false); err != nil {
				t.Fatal(err)
			}
		}
		start := time.Now()
		time.Sleep(time.Second)
		for range 2 {
			q.observe(uploadStart, start, 12*time.Second)
			q.release(uploadStart, uploadStart, uploadStart)
		}
		if q.part(chunk) != 32<<10 {
			t.Fatalf("expected four seconds of 64 KiB/s, got %d per slot", q.part(chunk))
		}
		time.Sleep(31 * time.Second)
		if q.part(chunk) != uploadFloor {
			t.Fatal("stale rate survived idle period")
		}
	})
}

// A queued read was legal on arrival. Another flow can cut its
// allowance before it reaches the front of the queue.
func TestUploadBudgetShrinkInQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, cancelEarly := range []bool{true, false} {
			q := uploadBudget{limit: chunk, last: time.Now()}
			if err := q.acquire(t.Context(), chunk, false); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			got := make(chan int, 1)
			go func() {
				n, err := q.admit(ctx, chunk, false)
				if err != nil && !errors.Is(err, context.Canceled) {
					t.Error(err)
				}
				got <- n
			}()
			checkUploadBudget(t, &q, chunk, 1)
			if cancelEarly {
				cancel()
			}
			q.release(chunk, chunk, uploadFloor)
			n := <-got
			cancel()
			if n == initialUpload {
				q.release(n, uploadFloor, uploadFloor)
			} else if n != 0 || !cancelEarly {
				t.Fatalf("unexpected grant %d", n)
			}
			checkUploadBudget(t, &q, 0, 0)
		}
	})
}
