package exchange

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// An active upload must not use the whole retry budget on retired
// paths before the bodyless cursor GET can confirm the replacement.
func TestUplinkPendingUpload(t *testing.T) {
	for _, name := range []string{"data", "EOF", "covered credit", "second move", "denied GET", "denied PUT", "cancel", "peer ready"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var current atomic.Pointer[Uplink]
				var attempts atomic.Int32
				var c *Client
				proceed := make(chan struct{})
				method, key, data, credit := "PUT", "/7", []byte("exact"), uint64(0)
				switch name {
				case "EOF":
					data = nil
				case "covered credit":
					method, key, data, credit = "POST", "/flow/91", nil, 91
				}
				up := &Uplink{Preferred: 1}
				up.Paths = movePaths(t, false, func(i int, r *http.Request) (*http.Response, error) {
					if r.Method == "GET" {
						if i == 1 {
							return nil, net.ErrClosed
						}
						select {
						case <-proceed:
						case <-r.Context().Done():
							return nil, r.Context().Err()
						}
						res := movedResponse(i, "\xff\xff\xff\xff")
						if name == "denied GET" {
							res.StatusCode = 403
						}
						return res, nil
					}
					got := []byte(nil)
					if r.Body != nil {
						defer r.Body.Close()
						got, _ = io.ReadAll(r.Body)
					}
					if r.Method != method || r.URL.Path != "/"+c.id+key || string(got) != string(data) {
						t.Error("request changed")
					}
					attempts.Add(1)
					res := movedResponse(i, "")
					if i == 1 {
						if name == "denied PUT" {
							res.StatusCode = 409
							return res, nil
						}
						return nil, io.ErrUnexpectedEOF
					}
					if i != 0 || !c.ready[0].Load() {
						t.Error("write before confirmation")
					}
					res.StatusCode = 204
					return res, nil
				})
				old := movePaths(t, false, func(i int, r *http.Request) (*http.Response, error) { current.Store(up); return nil, net.ErrClosed })
				c = moveClient(old, current.Load)
				if name == "second move" || name == "denied GET" {
					c.attached.Store(&Uplink{})
				}
				if name == "peer ready" {
					c.ready[0].Store(true)
					c.negotiated[0].Store(true)
				}
				c.received.Store(91)
				down := make(chan error, 1)
				go func() { down <- c.downloadFlow(ctx, new(memory)) }()
				synctest.Wait()
				upload := make(chan error, 1)
				go func() { _, _, err := c.doRequest(ctx, method, key, data, credit, true); upload <- err }()
				synctest.Wait()
				before := int32(1)
				if name == "peer ready" {
					before = 2
				}
				if attempts.Load() != before {
					t.Fatalf("%d requests before proof", attempts.Load())
				}
				if name == "cancel" {
					cancel()
				} else {
					time.Sleep(200 * time.Millisecond)
					close(proceed)
				}
				put, get := <-upload, <-down
				fail := name == "denied GET" || name == "denied PUT" || name == "cancel"
				want := int32(2)
				if fail || credit > 0 {
					want = 1
				}
				if (put != nil) != fail || attempts.Load() != want || (name == "denied GET" && !errors.Is(get, errRejected)) || (name == "denied PUT" && !errors.Is(put, errRejected)) {
					t.Fatalf("calls=%d upload=%v download=%v", attempts.Load(), put, get)
				}
			})
		})
	}
}
