package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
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

// Hold the first bulk upload in the queue check. A second stream must
// still be able to open and exchange data over the same session.
func TestUploadPressure(t *testing.T) {
	f := newFixture(t, 8, nil)
	f.check(t)
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	first := sync.OnceFunc(func() { close(entered); <-release })
	f.client.flow.live.upload = newWriteGate(func() bool { first(); return false })
	bulk := startFlow(t.Context(), f.client, false)
	defer bulk.Close()
	done := make(chan error, 1)
	go func() { done <- roundTrip(bulk, initialBurst*4) }()
	select {
	case <-entered:
	case e := <-done:
		t.Fatal("bulk upload bypassed queue", e)
	case <-time.After(3 * time.Second):
		t.Fatal("upload never reached queue")
	}
	for _, udp := range []bool{false, true} {
		c := startFlow(t.Context(), f.client, udp)
		defer c.Close()
		// Cross the burst boundary on UDP. Every datagram must bypass the wait.
		for sent := 0; sent <= initialBurst; sent += 1024 {
			if err := roundTrip(c, 1024); err != nil {
				t.Fatal(err)
			}
			if !udp {
				break
			}
		}
	}
	unblock()
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if f.handshakes.Load() != 1 || f.dials.Load() != 3 {
		t.Fatal("unexpected connection or retry")
	}
}

func TestOpenPriorityNeedsBothSignals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		busy := false
		q := newWriteGate(func() bool { return busy })
		q.minWait = time.Millisecond
		var blocked time.Time
		q.beginOpen(200 * time.Millisecond)
		time.Sleep(300 * time.Millisecond)
		if q.shouldYield(&blocked) {
			t.Fatal("slow destination held up a clear socket")
		}
		for range 2 {
			busy = true
			q.shouldYield(&blocked)
			time.Sleep(sustainedWait - time.Millisecond)
			q.shouldYield(&blocked)
			busy = false
			if q.shouldYield(&blocked) {
				t.Fatal("combined unrelated socket waits")
			}
		}
		busy = true
		q.shouldYield(&blocked)
		time.Sleep(sustainedWait)
		q.shouldYield(&blocked)
		busy = false
		if !q.shouldYield(&blocked) {
			t.Fatal("missed slow OPEN on a crowded socket")
		}
		q.endOpen()
		if q.shouldYield(&blocked) {
			t.Fatal("continued after the OPEN finished")
		}
		q.beginOpen(200 * time.Millisecond)
		time.Sleep(300*time.Millisecond - time.Nanosecond)
		if q.shouldYield(&blocked) {
			t.Fatal("ignored the measured gateway RTT")
		}
		time.Sleep(time.Nanosecond)
		if !q.shouldYield(&blocked) {
			t.Fatal("missed the grace deadline")
		}
		time.Sleep(openRelief - 300*time.Millisecond)
		if q.shouldYield(&blocked) {
			t.Fatal("used stale socket pressure")
		}
		q.endOpen()
	})
}

func TestOpenPrioritySharedDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newWriteGate(func() bool { return false })
		q.minWait = time.Millisecond
		q.congested = time.Now()
		q.beginOpen(time.Millisecond)
		var blocked time.Time
		time.Sleep(openGrace - time.Nanosecond)
		if q.shouldYield(&blocked) {
			t.Fatal("ignored minimum grace")
		}
		time.Sleep(time.Nanosecond)
		started := time.Now()
		if err := q.yield(t.Context()); err != nil || time.Since(started) != maxYield {
			t.Fatal("priority changed the per-record budget", err)
		}
		q.beginOpen(time.Second)
		q.endOpen()
		q.congested = time.Now()
		if !q.shouldYield(&blocked) {
			t.Fatal("overlapping OPEN reset the grace period")
		}
		time.Sleep(openRelief - maxYield)
		if q.shouldYield(&blocked) {
			t.Fatal("overlapping OPEN extended the deadline")
		}
		q.endOpen()
	})
}

func TestCancelUploadDuringOpenPriority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newWriteGate(func() bool { return false })
		q.minWait = time.Millisecond
		q.congested = time.Now()
		q.beginOpen(time.Millisecond)
		time.Sleep(openGrace)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- q.yield(ctx) }()
		synctest.Wait()
		cancel()
		if !errors.Is(<-done, context.Canceled) {
			t.Fatal("cancelled upload released data")
		}
		q.endOpen()
		if q.shouldYield(new(time.Time)) || len(q.turn) != 0 {
			t.Fatal("retained upload priority or queue ownership")
		}
	})
}

func TestUploadPriorityRequiresFullRoundTrip(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		busy := true
		q := newWriteGate(func() bool { return busy })
		q.minWait = 180 * time.Millisecond
		q.beginOpen(q.minWait)
		defer q.endOpen()
		time.Sleep(300 * time.Millisecond)
		var blocked time.Time
		q.shouldYield(&blocked)
		time.Sleep(q.minWait - time.Millisecond)
		q.shouldYield(&blocked)
		busy = false
		if q.shouldYield(&blocked) {
			t.Fatal("treated an ordinary acknowledgement delay as congestion")
		}
		busy = true
		q.shouldYield(&blocked)
		time.Sleep(q.minWait)
		q.shouldYield(&blocked)
		busy = false
		if !q.shouldYield(&blocked) {
			t.Fatal("missed a full round trip of pressure")
		}
		q.minWait = maxYield
		if q.shouldYield(&blocked) {
			t.Fatal("applied extra delay on a path longer than the sampling budget")
		}
	})
}
