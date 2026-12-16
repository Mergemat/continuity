package exchange

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestUplinkLateWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c *Client
		var current *Uplink
		seen := -1
		next := &Uplink{Preferred: 1, Paths: movePaths(t, false, func(i int, r *http.Request) (*http.Response, error) {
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
			// A retry from the old pool completes just after a GET proves H2
			// at the same index on the replacement.
			current = next
			c.adoptFamily(1)
			c.active.Store(1)
			c.attached.Store(next)
			res := movedResponse(i, "")
			res.StatusCode = 204
			return res, nil
		})
		c = moveClient(old, func() *Uplink { return current })
		c.ready[0].Store(true)
		c.negotiated[0].Store(true)
		for _, key := range []string{"/0", "/1"} {
			_, _, err := c.do(t.Context(), "PUT", key, []byte("x"))
			if err != nil {
				t.Fatal(err)
			}
		}
		if seen != 1 || c.Active() != 1 {
			t.Fatalf("old retry overrode verified path, next PUT path %d active %d", seen, c.Active())
		}
	})
}

func TestUplinkLateOpening(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var seen int
		next := &Uplink{Preferred: 1, Paths: movePaths(t, false, func(i int, r *http.Request) (*http.Response, error) {
			seen++
			return nil, net.ErrClosed
		})}
		old := movePaths(t, false, func(i int, r *http.Request) (*http.Response, error) {
			return nil, net.ErrClosed
		})
		c := moveClient(old, func() *Uplink { return next })
		_, _, _ = c.request(t.Context(), 0, "HEAD", "", nil, false)
		if seen != 0 {
			t.Fatal("a delayed standby opening followed a published uplink")
		}
	})
}

func TestUplinkConnectOnce(t *testing.T) {
	for _, last := range []int{0, 1} {
		t.Run([]string{"H3", "H2"}[last], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				up := bytes.Repeat([]byte("up"), 512)
				down := bytes.Repeat([]byte("down"), 128<<10)
				origin := &memory{src: bytes.NewReader(down)}
				session := NewSession(ctx, origin)
				defer session.Close()
				local := &memory{src: bytes.NewReader(up)}
				var now atomic.Pointer[Uplink]
				var opened, deletes, commits atomic.Int32
				waitGET := make(chan struct{})
				ready := make(chan struct{})
				var a, b, c *Uplink
				call := func(i int, r *http.Request) (*http.Response, error) {
					r.TLS, r.ProtoMajor = lateTLS(), 3-i%2
					if r.Body == nil {
						r.Body = http.NoBody
					}
					defer r.Body.Close()
					rec := httptest.NewRecorder()
					session.ServeHTTP(rec, r)
					res := rec.Result()
					res.TLS, res.ProtoMajor = r.TLS, r.ProtoMajor
					if r.Method == "HEAD" {
						opened.Add(1)
						res.Header.Set("Exchange-Connected", "1")
					}
					if r.Method == "DELETE" {
						deletes.Add(1)
					}
					return res, nil
				}
				c = &Uplink{Preferred: last, Paths: movePaths(t, false, func(i int, r *http.Request) (*http.Response, error) {
					if i != last || r.Method == "HEAD" {
						if r.Body != nil {
							r.Body.Close()
						}
						return nil, net.ErrClosed
					}
					return call(i, r)
				})}
				b = &Uplink{Preferred: 1, Paths: movePaths(t, true, func(i int, r *http.Request) (*http.Response, error) {
					if i != 3 || r.Method != "PUT" {
						if r.Body != nil {
							r.Body.Close()
						}
						return nil, net.ErrClosed
					}
					res, err := call(i, r)
					if err != nil {
						return nil, err
					}
					res.Body.Close()
					if r.ContentLength > 0 {
						commits.Add(1)
						now.Store(c)
						close(ready)
					} else {
						<-ready
					}
					return nil, net.ErrClosed
				})}
				a = &Uplink{Paths: movePaths(t, false, func(i int, r *http.Request) (*http.Response, error) {
					if i != 1 {
						return nil, net.ErrClosed
					}
					if r.Method == "HEAD" {
						return call(i, r)
					}
					if r.Method == "GET" {
						close(waitGET)
						select {
						case <-ready:
							return nil, net.ErrClosed
						case <-r.Context().Done():
							return nil, r.Context().Err()
						}
					}
					if r.Method == "PUT" {
						res, err := call(i, r)
						if err != nil {
							return nil, err
						}
						res.Body.Close()
						if r.ContentLength > 0 {
							<-waitGET
							commits.Add(1)
							now.Store(b)
						} else {
							<-ready
						}
						return nil, net.ErrClosed
					}
					return nil, io.ErrUnexpectedEOF
				})}
				cl := NewDualClient([2]Path(a.Paths[:2]), [2]Path(a.Paths[2:]), 12*time.Second)
				cl.FollowUplink(now.Load, nil)
				cl.PreferH2 = true
				cl.Stall = 4 * time.Second
				cl.History = new(PathHistory)
				err := cl.Connect(ctx, local, "192.0.2.81:443", nil)
				if err != nil || !bytes.Equal(up, origin.dst.Bytes()) || !bytes.Equal(down, local.dst.Bytes()) || opened.Load() != 1 || deletes.Load() != 1 || commits.Load() != 2 || cl.attached.Load() != c {
					t.Fatalf("err %v opened %d deleted %d replied %d up %d down %d", err, opened.Load(), deletes.Load(), commits.Load(), origin.dst.Len(), local.dst.Len())
				}
				if err := cl.Connect(ctx, local, "192.0.2.81:443", nil); err == nil || errors.Is(err, context.Canceled) || opened.Load() != 1 {
					t.Error("opened twice")
				}
			})
		})
	}
}
