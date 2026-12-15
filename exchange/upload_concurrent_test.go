package exchange

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"
)

// Each client has its own session, one shared primary and an ideal reserve.
// Buffer complete PUTs before sharing 128 Kibit/s equally across active bodies.
func TestConcurrentUploads(t *testing.T) {
	for _, n := range []int{1, 2, 4, 8} {
		t.Run(fmt.Sprintf("%d", n), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { simulateConcurrentUploads(t, n, chunk) })
		})
	}
}

type bufferedPUT struct {
	ctx        context.Context
	size, left int
	ready      chan struct{}
}

func bufferedUploadPath(session *Session, queue chan<- *bufferedPUT) Path {
	return Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		if queue != nil && len(body) > 0 {
			p := &bufferedPUT{r.Context(), len(body), len(body), make(chan struct{})}
			queue <- p
			select {
			case <-p.ctx.Done():
				return nil, p.ctx.Err()
			case <-p.ready:
			}
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.TLS, r.ProtoMajor = testState(), 2
		rec := httptest.NewRecorder()
		session.ServeHTTP(rec, r)
		res := rec.Result()
		res.TLS, res.ProtoMajor = r.TLS, 2
		return res, nil
	})}
}

// Some packet stacks regularly return less than a full 8 KiB read.
// A batch of small writes can occupy the whole shared byte allowance.
func TestConcurrentShortWrites(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { simulateConcurrentUploads(t, 4, 4096) })
}

type shortUpload struct {
	*memory
	cap int
}

func (s *shortUpload) Read(p []byte) (int, error) {
	return s.memory.Read(p[:min(len(p), s.cap)])
}

func simulateConcurrentUploads(t *testing.T, n, part int) {
	const size = 256 << 10
	queue := make(chan *bufferedPUT, n*window)
	done := make(chan uint64, n)
	parent, stop := context.WithCancel(t.Context())
	defer stop()
	h := new(PathHistory)
	start := time.Now()
	for i := range n {
		go func() {
			var retries uint64
			defer func() { done <- retries }()
			ctx, cancel := context.WithCancelCause(parent)
			defer cancel(nil)
			dst := &memory{src: bytes.NewReader(nil)}
			session := NewSession(ctx, dst)
			defer session.Close()
			paths := [2]Path{bufferedUploadPath(session, queue), bufferedUploadPath(session, nil)}
			c := NewClient(paths, 12*time.Second)
			c.History, c.Stall = h, 4*time.Second
			for j := range paths {
				if _, _, err := c.request(ctx, j, "HEAD", "", nil, false); err != nil {
					t.Error(err)
					return
				}
			}
			data := make([]byte, size)
			for off := range data {
				data[off] = byte(i + off/1024)
			}
			err := c.upload(ctx, &shortUpload{&memory{src: bytes.NewReader(data)}, part}, cancel, 0)
			_, retries = c.Counts()
			if err != nil || !bytes.Equal(data, dst.dst.Bytes()) {
				t.Errorf("session %d failed or delivered corrupt data: %v", i, err)
			}
		}()
	}
	var active []*bufferedPUT
	var peak, wasted int
	for {
		synctest.Wait()
		if len(done) == n {
			break
		}
		for len(queue) > 0 {
			active = append(active, <-queue)
		}
		if len(active) == 0 || time.Since(start) > 5*time.Minute {
			t.Fatal("no upload progress")
		}
		// One 1/16 s tick serves at most 1024 bytes, serializing the
		// aggregate byte budget without favoring any goroutine order.
		share := 1024 / len(active)
		total := 0
		for _, p := range active {
			total += p.size
			p.left = max(0, p.left-share)
		}
		peak = max(peak, total)
		time.Sleep(time.Second / 16)
		synctest.Wait() // Let every timeout at this instant run before accounting.
		pending := active[:0]
		for _, p := range active {
			switch {
			case p.ctx.Err() != nil:
				wasted += p.size - p.left
			case p.left == 0:
				close(p.ready)
			default:
				pending = append(pending, p)
			}
		}
		active = pending
	}
	var retries uint64
	for range n {
		retries += <-done
	}
	t.Logf("sessions=%d elapsed=%v peak=%d KiB retries=%d discarded=%d KiB", n, time.Since(start), peak>>10, retries, wasted>>10)
	if retries != 0 || wasted != 0 || peak > initialUpload {
		t.Fatal("avoidable retries on a continuously draining shared uplink")
	}
}
