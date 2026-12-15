package exchange

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestUploadProgress(t *testing.T) {
	for _, tc := range []struct {
		name     string
		interval time.Duration
	}{
		{"fast", time.Millisecond},
		{"slow", time.Second},
		{"silent", time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// Eight independent readers consume 2 KiB per interval each.
				// Both speeds must keep them busy for the entire 256 KiB.
				const size = window * (32 << 10)
				var uploaded atomic.Int64
				p := Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					defer r.Body.Close()
					var block [2048]byte
					for unread := r.ContentLength; unread > 0; {
						select {
						case <-r.Context().Done():
							return nil, r.Context().Err()
						case <-time.After(tc.interval):
						}
						n, err := io.ReadFull(r.Body, block[:min(unread, int64(len(block)))])
						if err != nil {
							return nil, err
						}
						unread -= int64(n)
						uploaded.Add(int64(n))
					}
					return &http.Response{StatusCode: 204, ProtoMajor: 2, TLS: testState(), Body: http.NoBody}, nil
				})}
				c := NewClient([2]Path{p, p}, 12*time.Second)
				c.Stall = 4 * time.Second
				for i := range c.paths {
					c.ready[i].Store(true)
				}
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				start := time.Now()
				err := c.upload(ctx, &memory{src: bytes.NewReader(make([]byte, size))}, cancel, 0)
				elapsed := time.Since(start)
				attempts, retries := c.Counts()
				t.Logf("elapsed=%v attempts=%d retries=%d bytes=%d", elapsed, attempts, retries, uploaded.Load())
				if tc.name == "silent" {
					if err == nil || elapsed > 2*c.timeout {
						t.Fatal("silent upload exceeded normal timeout budget", err)
					}
					return
				}
				if err != nil || uploaded.Load() != size || retries != 0 || elapsed != 16*tc.interval {
					t.Fatal("upload failed despite steady progress", err)
				}
			})
		})
	}
}
