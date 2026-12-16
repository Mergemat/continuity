package exchange

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// An adapter can lose its route before the OS reports a change. Keep
// the committed bytes, part number, and destination across that gap.
func TestUplinkEarlyLoss(t *testing.T) {
	for _, mode := range []string{"cursor", "PUT", "EOF", "DELETE", "credit", "another loss", "rejected", "canceled", "closed", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var current atomic.Pointer[Uplink]
				retired := make(chan struct{})
				var c *Client
				var count, after atomic.Int32
				var data []byte
				method, key := "GET", "/flow/3"
				var credit uint64
				switch mode {
				case "PUT":
					method, key, data = "PUT", "/7", []byte("part")
				case "EOF":
					method, key = "PUT", "/8"
				case "credit":
					method, credit = "POST", 3
				case "DELETE":
					method, key = "DELETE", ""
				}
				old := movePaths(t, false, func(i int, r *http.Request) (*http.Response, error) {
					count.Add(1)
					if mode == "rejected" {
						res := movedResponse(i, "")
						res.StatusCode = 403
						return res, nil
					}
					return nil, syscall.ECONNREFUSED
				})
				c = moveClient(old, current.Load)
				c.received.Store(3)
				if mode == "another loss" {
					oldU := &Uplink{Paths: old, Preferred: 1, Retired: retired}
					c.attached.Store(oldU)
					current.Store(oldU)
				} else {
					c.retired = retired
				}
				up := &Uplink{Preferred: 1, Paths: movePaths(t, true, func(i int, r *http.Request) (*http.Response, error) {
					after.Add(1)
					var payload []byte
					if r.Body != nil {
						payload, _ = io.ReadAll(r.Body)
						r.Body.Close()
					}
					if i != 3 || r.Method != method || r.URL.Path != "/"+c.id+key || string(payload) != string(data) {
						t.Errorf("wrong replay %d %s %s %q", i, r.Method, r.URL.Path, payload)
					}
					if r.Method == "GET" {
						return movedResponse(i, "\x00\x00\x00\x03def\xff\xff\xff\xff"), nil
					}
					res := movedResponse(i, "")
					res.StatusCode = 204
					return res, nil
				})}
				done := make(chan error, 1)
				start := time.Now()
				ep := new(memory)
				go func() {
					if method == "GET" {
						done <- c.downloadFlow(ctx, ep)
						return
					}
					_, _, err := c.doRequest(ctx, method, key, data, credit, true)
					done <- err
				}()
				synctest.Wait()
				if mode == "rejected" {
					if err := <-done; !errors.Is(err, errRejected) || count.Load() != 1 || !time.Now().Equal(start) {
						t.Fatalf("delayed or retried denial %d %v", count.Load(), err)
					}
					return
				}
				if len(done) != 0 || count.Load() != 2 {
					t.Fatalf("did not wait after normal recovery (%d attempts)", count.Load())
				}
				time.Sleep(1500 * time.Millisecond)
				switch mode {
				case "canceled":
					cancel()
				case "closed":
					close(retired)
				case "timeout":
				default:
					current.Store(up)
					close(retired)
				}
				err := <-done
				switch mode {
				case "canceled", "closed", "timeout":
					want := 1500 * time.Millisecond
					if mode == "timeout" {
						want = 6 * time.Second
					}
					if err == nil || after.Load() != 0 || time.Since(start) != want {
						t.Fatalf("unexpected expiry %v %v", time.Since(start), err)
					}
				default:
					if err != nil || after.Load() != 1 || count.Load() != 2 || time.Since(start) != 1500*time.Millisecond {
						t.Fatalf("old=%d replacement=%d %v after %v", count.Load(), after.Load(), err, time.Since(start))
					}
					if method == "GET" && (ep.dst.String() != "def" || c.attached.Load() != up) {
						t.Fatal("lost response")
					}
				}
			})
		})
	}
}

func TestUplinkWaitBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := moveClient(movePaths(t, false, nil), func() *Uplink { return nil })
		c.retired = make(chan struct{})
		now := time.Now()
		by := now.Add(400 * time.Millisecond)
		for _, err := range []error{errRejected, errors.New("invalid frame"), errors.New("untrusted certificate")} {
			if u, _ := c.awaitUplink(t.Context(), nil, err, by); u != nil || !time.Now().Equal(now) {
				t.Fatal("waited without a transport error")
			}
		}
		if u, _ := c.awaitUplink(t.Context(), nil, net.ErrClosed, by); u != nil || !time.Now().Equal(by) {
			t.Fatal("did not respect remaining deadline")
		}
	})
}
