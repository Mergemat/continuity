package exchange

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

// A failed cumulative POST can be waiting for the next publication
// while the receiver proves its position on the current uplink.
func TestUplinkSupersededCredit(t *testing.T) {
	for _, mode := range []string{"cursor", "newer receipt", "only queued", "lower", "cancellation", "denial", "PUT"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var cur *Uplink
				var c *Client
				var writes int
				u := &Uplink{Preferred: 1, Retired: make(chan struct{})}
				u.Paths = movePaths(t, false, func(i int, r *http.Request) (*http.Response, error) {
					if r.Method == "GET" {
						if i != 1 || r.URL.Path != "/"+c.id+"/flow/91" || r.Body != nil {
							t.Error("wrong cursor")
						}
						return movedResponse(i, ""), nil
					}
					writes++
					if r.Body != nil {
						r.Body.Close()
					}
					if mode == "denial" {
						c.confirmCredit(91)
						res := movedResponse(i, "")
						res.StatusCode = 403
						return res, nil
					}
					return nil, net.ErrClosed
				})
				old := movePaths(t, false, func(i int, r *http.Request) (*http.Response, error) {
					if r.Body != nil {
						r.Body.Close()
					}
					cur = u
					return nil, net.ErrClosed
				})
				c = moveClient(old, func() *Uplink { return cur })
				c.ready[0].Store(true)
				c.negotiated[0].Store(true)
				c.received.Store(91)
				start := time.Now()
				done := make(chan error, 1)
				go func() {
					if mode == "PUT" {
						_, _, err := c.do(ctx, "PUT", "/1", []byte("x"))
						done <- err
						return
					}
					_, _, err := c.doWithCredit(ctx, "POST", "/flow/91", nil, 91)
					done <- err
				}()
				synctest.Wait()
				if mode == "denial" {
					if err := <-done; !errors.Is(err, errRejected) || writes != 1 || time.Since(start) != 0 {
						t.Fatalf("denial retried or ignored: %v", err)
					}
					return
				}
				if len(done) != 0 || writes != 2 {
					t.Fatal("did not exhaust old POST attempts before waiting")
				}
				time.Sleep(100 * time.Millisecond)
				switch mode {
				case "cursor":
					got, err := c.reattach(ctx, u, 1)
					if err != nil {
						t.Fatal(err)
					}
					got.cancel()
					got.response.Body.Close()
				case "lower":
					c.confirmCredit(90)
				case "only queued":
					c.received.Store(99)
					c.queuedCredit.Store(99)
				case "newer receipt", "PUT", "cancellation":
					c.received.Store(99)
					c.confirmCredit(99)
					if mode == "cancellation" {
						cancel()
					}
				}
				err := <-done
				success := mode == "cursor" || mode == "newer receipt"
				if mode == "cancellation" && time.Since(start) != 100*time.Millisecond {
					t.Fatal("cancellation did not interrupt the wait")
				}
				if (err == nil) != success || writes != 2 || time.Since(start) > 6*time.Second {
					t.Fatalf("writes=%d confirmed=%d elapsed=%v err=%v", writes, c.confirmed.Load(), time.Since(start), err)
				}
			})
		})
	}
}
