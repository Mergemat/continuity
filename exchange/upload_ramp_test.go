package exchange

import (
	"bytes"
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// A small or slow receipt cannot erase a stall. A qualifying receipt
// must keep the bytes and dispatch times of other recent successes.
func TestUploadRampProof(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		for _, tc := range []struct {
			name             string
			limit, size      int
			elapsed, timeout time.Duration
			want             int
		}{
			{"small", initialUpload, uploadStart - 1, 400 * time.Millisecond, 12 * time.Second, initialUpload},
			{"slow", initialUpload, uploadStart, 1500 * time.Millisecond, 12 * time.Second, initialUpload},
			{"old", initialUpload, uploadStart, 5 * time.Second, time.Minute, initialUpload},
			{"expanded", 2 * initialUpload, uploadStart, 400 * time.Millisecond, 12 * time.Second, 2 * initialUpload},
			// Only the 8 and 32 KiB receipts remain, covering one second.
			{"recovered", initialUpload, uploadStart, time.Second, 12 * time.Second, 160 << 10},
		} {
			q := uploadBudget{limit: tc.limit}
			q.observe(uploadStart, now.Add(-7*time.Second), tc.timeout)
			q.observe(uploadFloor, now.Add(-400*time.Millisecond), tc.timeout)
			q.observe(tc.size, now.Add(-tc.elapsed), tc.timeout)
			if q.limit == tc.limit && q.recent[0].size != uploadStart {
				t.Errorf("%s: discarded the stall without proof of recovery", tc.name)
			}
			if q.limit != tc.want {
				t.Errorf("%s: allowance %d, want %d", tc.name, q.limit, tc.want)
			}
		}
	})
}

// Serialize data in part order, with propagation and receipt delays
// overlapping later transfers. Delay only the first two replies.
type rampCase struct {
	name              string
	rate              int
	rtt, stall, limit time.Duration
}

func TestUploadRamp(t *testing.T) {
	for _, tc := range []rampCase{
		{"64Kibit", 8 << 10, 400 * time.Millisecond, 0, 32405 * time.Millisecond},
		{"128Kibit", 16 << 10, 400 * time.Millisecond, 0, 16403 * time.Millisecond},
		{"clean", 2 << 20, 400 * time.Millisecond, 0, 950 * time.Millisecond},
		{"stalled400", 2 << 20, 400 * time.Millisecond, 4 * time.Second, 5400 * time.Millisecond},
		{"stalled700", 2 << 20, 700 * time.Millisecond, 4 * time.Second, 6300 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, tc.run)
		})
	}
}

func (tc rampCase) run(t *testing.T) {
	const size = (256 << 10) + 40
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	dst := &memory{src: bytes.NewReader(nil)}
	s := NewSession(ctx, dst)
	defer s.Close()
	base := bufferedUploadPath(s, nil)
	turns := make([]chan struct{}, size/uploadFloor+3)
	for i := range turns {
		turns[i] = make(chan struct{})
	}
	close(turns[0])
	var mu sync.Mutex
	var active, peak int
	seen := make([]bool, len(turns))
	p := Path{Address: base.Address, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != "PUT" {
			return base.Transport.RoundTrip(r)
		}
		i, err := strconv.Atoi(r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:])
		if err != nil || i < 0 || i+1 >= len(turns) {
			r.Body.Close()
			return nil, errRejected
		}
		n := int(r.ContentLength)
		mu.Lock()
		if seen[i] {
			mu.Unlock()
			r.Body.Close()
			return nil, errRejected
		}
		seen[i] = true
		active += n
		peak = max(peak, active)
		mu.Unlock()
		defer func() {
			mu.Lock()
			active -= n
			mu.Unlock()
		}()
		select {
		case <-r.Context().Done():
			r.Body.Close()
			return nil, r.Context().Err()
		case <-turns[i]:
		}
		time.Sleep(time.Second * time.Duration(n) / time.Duration(tc.rate))
		close(turns[i+1])
		time.Sleep(tc.rtt / 2)
		res, err := base.Transport.RoundTrip(r)
		if i < 2 {
			time.Sleep(tc.stall)
		}
		time.Sleep(tc.rtt / 2)
		return res, err
	})}
	c := uploadEOFClient(t, p)
	c.History, c.TraceDownload = new(PathHistory), true
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i/1024 + i/(256<<10))
	}
	start := time.Now()
	if err := c.upload(ctx, &memory{src: bytes.NewReader(data)}, cancel, 0); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	_, retries := c.Counts()
	t.Logf("elapsed=%v peak=%d KiB retries=%d queue=%d ms", elapsed, peak>>10, retries, c.UploadQueueWait())
	if retries != 0 || !s.inEOF || !bytes.Equal(dst.dst.Bytes(), data) {
		t.Fatal("retried or incomplete upload")
	}
	if tc.rate <= 16<<10 && peak > initialUpload {
		t.Fatal("cold allowance exceeded on slow link")
	}
	ideal := tc.rtt + time.Second*size/time.Duration(tc.rate)
	if c.UploadQueueWait() < (tc.stall+tc.rtt).Milliseconds() || elapsed < ideal || elapsed > tc.limit {
		t.Fatal("unexpected upload queue or ramp time")
	}
}
