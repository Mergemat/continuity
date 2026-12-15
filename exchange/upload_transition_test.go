package exchange

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"testing/synctest"
	"time"
)

// A previous upload finished on a fast link. New sessions reuse the pool
// after a sudden slowdown. Both transports traverse the same last mile.
func TestUploadTransition(t *testing.T) {
	for _, n := range []int{1, 2, 4} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { simulateUploadTransition(t, n) })
		})
	}
}

func simulateUploadTransition(t *testing.T, n int) {
	const size = 256 << 10
	parent, stop := context.WithCancel(t.Context())
	defer stop()
	h := new(PathHistory)
	type result struct {
		retries   uint64
		delivered int
		err       error
	}
	upload := func(i int, queue chan<- *bufferedPUT) result {
		ctx, cancel := context.WithCancelCause(parent)
		defer cancel(nil)
		dst := &memory{src: bytes.NewReader(nil)}
		s := NewSession(ctx, dst)
		p := bufferedUploadPath(s, queue)
		c := NewClient([2]Path{p, p}, 12*time.Second)
		c.History, c.Stall = h, 4*time.Second
		for j := range c.paths {
			if _, _, err := c.request(ctx, j, "HEAD", "", nil, false); err != nil {
				s.Close()
				return result{err: err}
			}
		}
		data := make([]byte, size)
		for off := range data {
			data[off] = byte(i + off/1024)
		}
		err := c.upload(ctx, &memory{src: bytes.NewReader(data)}, cancel, 0)
		s.Close()
		if err == nil && !bytes.Equal(data, dst.dst.Bytes()) {
			t.Errorf("session %d delivered corrupt data", i)
		}
		_, retries := c.Counts()
		return result{retries, dst.dst.Len(), err}
	}
	if r := upload(-1, nil); r.err != nil || r.retries != 0 {
		t.Fatal("warm-up failed", r)
	}
	time.Sleep(time.Second)
	start := time.Now()
	queue := make(chan *bufferedPUT, n*window)
	done := make(chan result, n)
	for i := range n {
		go func() { done <- upload(i, queue) }()
	}

	var active []*bufferedPUT
	var peak, sent int
	for {
		synctest.Wait()
		if len(done) == n {
			break
		}
		for len(queue) > 0 {
			active = append(active, <-queue)
		}
		if len(active) == 0 || time.Since(start) > 3*time.Minute {
			t.Fatal("no upload progress")
		}
		// Share 1 KiB per tick equally across all buffered PUTs. Let
		// deadlines at the end of each tick expire before delivery.
		share := 1024 / len(active)
		total := 0
		for _, p := range active {
			total += p.size
			drain := min(p.left, share)
			sent += drain
			p.left -= drain
		}
		peak = max(peak, total)
		time.Sleep(time.Second / 16)
		synctest.Wait()
		pending := active[:0]
		for _, p := range active {
			if p.ctx.Err() != nil {
				continue
			}
			if p.left == 0 {
				close(p.ready)
			} else {
				pending = append(pending, p)
			}
		}
		active = pending
	}
	var retries uint64
	var failed, delivered int
	var firstErr error
	for range n {
		r := <-done
		retries += r.retries
		delivered += r.delivered
		if r.err != nil {
			failed++
			if firstErr == nil {
				firstErr = r.err
			}
		}
	}
	t.Logf("sessions=%d elapsed=%v peak=%d sent=%d delivered=%d retries=%d failed=%d",
		n, time.Since(start), peak, sent, delivered, retries, failed)
	if failed != 0 || retries != 0 || peak > initialUpload || sent != n*size || delivered != n*size {
		t.Fatalf("failed to adapt to a continuously draining uplink (first error: %v)", firstErr)
	}
}
