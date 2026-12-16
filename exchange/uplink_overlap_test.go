package exchange

import (
	"net"
	"net/http"
	"testing"
	"testing/synctest"
)

func TestUplinkOverlap(t *testing.T) {
	for _, mode := range []string{"old completion", "start"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var c *Client
				var cur *Uplink
				seen := -1
				preferred := 1
				overlap := mode == "start"
				if overlap {
					preferred = 0
				}
				next := &Uplink{Preferred: preferred, Paths: movePaths(t, false, func(i int, r *http.Request) (*http.Response, error) {
					seen = i
					r.Body.Close()
					res := movedResponse(i, "")
					res.StatusCode = 204
					return res, nil
				})}
				old := movePaths(t, false, func(i int, r *http.Request) (*http.Response, error) {
					r.Body.Close()
					if i == 1 {
						return nil, net.ErrClosed
					}
					overlap = true
					res := movedResponse(i, "")
					res.StatusCode = 204
					return res, nil
				})
				install := func() {
					overlap = false
					cur = next
					c.adoptFamily(preferred)
					c.active.Store(int32(preferred))
					c.attached.Store(next)
				}
				c = moveClient(old, func() *Uplink {
					old := cur
					if overlap {
						install()
						if mode == "old completion" {
							return old
						}
					}
					return cur
				})
				c.ready[0].Store(true)
				c.negotiated[0].Store(true)
				if mode == "old completion" {
					if _, _, err := c.do(t.Context(), "PUT", "/0", []byte("x")); err != nil {
						t.Fatal(err)
					}
					if overlap {
						install()
					}
				}
				if _, _, err := c.do(t.Context(), "PUT", "/1", []byte("x")); err != nil {
					t.Fatal(err)
				}
				if seen != preferred || c.Active() != preferred {
					t.Fatalf("latest %d next PUT %d active %d", preferred, seen, c.Active())
				}
			})
		})
	}
}
