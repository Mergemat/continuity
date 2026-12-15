package exchange

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// A lossless, already connected path. Time only PUTs, including EOF.
// Payload bytes share one serializer. Propagation overlaps serialization
// of later parts and we ignore request headers and TLS overhead.
func TestUploadLatency(t *testing.T) {
	for _, rtt := range []time.Duration{100 * time.Millisecond, 400 * time.Millisecond, 700 * time.Millisecond, time.Second} {
		for _, size := range []int{256 << 10, 2 << 20} {
			for _, policy := range []string{"pooled", "fixed32", "prePool"} {
				t.Run(fmt.Sprintf("%s/%dKiB/%s", rtt, size>>10, policy), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						simulateUploadLatency(t, rtt, size, policy)
					})
				})
			}
		}
	}

}
func simulateUploadLatency(t *testing.T, rtt time.Duration, size int, policy string) {
	const rate = 2 << 20

	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	dst := &memory{src: bytes.NewReader(nil)}
	s := NewSession(ctx, dst)
	defer s.Close()
	base := bufferedUploadPath(s, nil)

	// Let the part index break ties between concurrent requests, rather
	// than charging a full link's worth of bandwidth to each goroutine.
	turn := make([]chan struct{}, size/uploadFloor+2)
	for i := range turn {
		turn[i] = make(chan struct{})
	}
	close(turn[0])
	var mu sync.Mutex
	var active, peak, outstanding, peakRequests, beforeAck, sent int
	var start time.Time
	var firstAck, lastAck, eofSent time.Duration
	p := Path{Address: base.Address, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != "PUT" {
			return base.Transport.RoundTrip(r)
		}
		_, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		i, err := strconv.Atoi(key)
		if err != nil || i < 0 || i+1 >= len(turn) {
			r.Body.Close()
			return nil, errRejected
		}
		n := int(r.ContentLength)
		mu.Lock()
		outstanding++
		peakRequests = max(peakRequests, outstanding)
		active += n
		peak = max(peak, active)
		if firstAck == 0 {
			beforeAck += n
		}
		if n == 0 {
			eofSent = time.Since(start)
		}
		mu.Unlock()
		select {
		case <-r.Context().Done():
			r.Body.Close()
			return nil, r.Context().Err()
		case <-turn[i]:
		}
		time.Sleep(time.Second * time.Duration(n) / rate)
		sent += n
		close(turn[i+1])
		time.Sleep(rtt / 2)
		res, err := base.Transport.RoundTrip(r)
		time.Sleep(rtt / 2)
		mu.Lock()
		active -= n
		outstanding--
		if n > 0 {
			lastAck = time.Since(start)
			if firstAck == 0 {
				firstAck = lastAck
			}
		}
		mu.Unlock()
		return res, err
	})}
	c := NewClient([2]Path{p, p}, 12*time.Second)
	c.History, c.Stall, c.TraceDownload = new(PathHistory), 4*time.Second, true
	for i := range c.paths {
		if _, _, err := c.request(ctx, i, "HEAD", "", nil, false); err != nil {
			t.Fatal(err)
		}
	}
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i/1024 + i/(256<<10))
	}
	start = time.Now()
	var err error
	if policy == "pooled" {
		err = c.upload(ctx, &memory{src: bytes.NewReader(data)}, cancel, 0)
	} else {
		err = referenceLatencyUpload(ctx, c, data, policy == "prePool")
	}
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	attempts, retries := c.Counts()
	ideal := rtt + time.Second*time.Duration(size)/rate
	t.Logf("elapsed=%v ideal=%v linkIdle=%v EOFsent=%v EOFtail=%v firstAck=%v beforeAck=%dKiB peak=%dKiB peakPUTs=%d PUTs=%d retries=%d sent=%d maxQueueMs=%d",
		elapsed, ideal, lastAck-ideal, eofSent, elapsed-lastAck, firstAck, beforeAck>>10, peak>>10, peakRequests, attempts-2, retries, sent, c.UploadQueueWait())
	s.mu.Lock()
	complete := s.inEOF && bytes.Equal(dst.dst.Bytes(), data)
	s.mu.Unlock()
	if !complete || sent != size || retries != 0 || lastAck < ideal || peakRequests > window || peak > window*chunk {
		t.Fatal("incorrect upload or link accounting")
	}
	if policy == "pooled" && beforeAck > initialUpload {
		t.Fatal("cold upload exceeded its initial allowance")
	}
	// With a bandwidth-delay product over the 1 MiB ceiling, even a
	// full window will stall. Allow extra turns for the ramp and a
	// second window. Fixed 32 KiB reads miss both long-RTT bounds.
	limit := ideal + 2*rtt
	if rtt > 500*time.Millisecond && size > window*chunk {
		limit += rtt * 3 / 2
	}
	if policy == "pooled" && elapsed > limit {
		t.Fatal("slow upload ramp or EOF")
	}
	if policy != "pooled" && (elapsed-lastAck != rtt || beforeAck != window*(32<<10)) {
		t.Fatal("unexpected reference window or EOF timing")
	}
}

// Fixed 32 KiB bodies isolate the cost of a small window. The pre-pool
// client also doubled full parts on fast receipts. Both references wait
// for all data receipts before sending the empty PUT.
func referenceLatencyUpload(ctx context.Context, c *Client, data []byte, grow bool) error {
	type receipt struct {
		size    int
		elapsed time.Duration
		err     error
	}
	var pending []chan receipt
	capacity := 32 << 10
	wait := func() error {
		r := <-pending[0]
		pending = pending[1:]
		if grow && r.size == capacity && r.elapsed < 500*time.Millisecond {
			capacity = min(chunk, capacity*2)
		}
		return r.err
	}
	var n uint64
	for len(data) > 0 {
		if len(pending) == window {
			if err := wait(); err != nil {
				return err
			}
		}
		part := data[:min(len(data), capacity)]
		data = data[len(part):]
		done := make(chan receipt, 1)
		pending = append(pending, done)
		key := partKey(n)
		n++
		go func() {
			start := time.Now()
			_, _, err := c.do(ctx, "PUT", key, part)
			done <- receipt{len(part), time.Since(start), err}
		}()
	}
	for len(pending) > 0 {
		if err := wait(); err != nil {
			return err
		}
	}
	_, _, err := c.do(ctx, "PUT", partKey(n), nil)
	return err
}
