package exchange

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func movePaths(t *testing.T, reverse bool, f func(int, *http.Request) (*http.Response, error)) []Path {
	paths := make([]Path, 4)
	for j := range paths {
		i := j
		if reverse {
			i ^= 2
		}
		addr := [2]string{"192.0.2.1:443", "[2001:db8::1]:443"}[i/2]
		paths[j] = Path{Address: addr, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.Host != addr || r.URL.Host != addr || r.URL.Scheme != "https" {
				t.Errorf("changed authority %s %s", addr, r.URL)
			}
			if r.Method != "HEAD" && (r.Header.Get("Exchange-Target") != "" || r.Header.Get("Exchange-Start") != "") {
				t.Error("reopened target")
			}
			return f(i, r)
		})}
	}
	return paths
}

func moveClient(paths []Path, source func() *Uplink) *Client {
	c := NewDualClient([2]Path(paths[:2]), [2]Path(paths[2:]), 12*time.Second)
	c.FollowUplink(source, nil)
	c.PreferH2 = true
	c.Stall = 4 * time.Second
	c.target = "192.0.2.81:443"
	c.streaming.Store(true)
	c.ready[1].Store(true)
	c.negotiated[1].Store(true)
	c.active.Store(1)
	return c
}

func movedResponse(i int, s string) *http.Response {
	h := make(http.Header)
	h.Set(flowHeader, flowVersion)
	return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(s)), TLS: lateTLS(), ProtoMajor: 3 - i%2}
}

func TestUplinkRepeatedCursor(t *testing.T) {
	for _, name := range []string{"headers", "body", "empty", "denied", "cancel", "partial", "idle"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var c *Client
				var current *Uplink
				count := 0
				const prefix = "\x00\x00\x00\x03abc\x00\x00\x00\x03d"
				const suffix = "\x00\x00\x00\x03def\xff\xff\xff\xff"
				c3 := &Uplink{Preferred: 0, Paths: movePaths(t, false, func(i int, r *http.Request) (*http.Response, error) {
					count++
					cursor := 3
					if name == "partial" {
						cursor = 6
					}
					if i != 0 || r.Method != "GET" || r.URL.Path != "/"+c.id+"/flow"+partKey(uint64(cursor)) || r.Body != nil {
						t.Errorf("wrong last cursor/path %d %s", i, r.URL)
					}
					return movedResponse(i, suffix), nil
				})}
				b2 := &Uplink{Preferred: 1, Paths: movePaths(t, true, func(i int, r *http.Request) (*http.Response, error) {
					count++
					if i != 3 || r.Method != "GET" || r.URL.Path != "/"+c.id+"/flow/3" || r.Body != nil {
						t.Errorf("wrong intermediate cursor/path %d %s", i, r.URL)
					}
					switch name {
					case "idle":
						time.Sleep(2 * time.Second)
						return movedResponse(i, suffix), nil
					case "empty":
						if count == 1 {
							return movedResponse(i, ""), nil
						}
						return movedResponse(i, suffix), nil
					case "cancel":
						cancel()
					}
					current = c3
					switch name {
					case "denied":
						res := movedResponse(i, "")
						res.StatusCode = 403
						return res, nil
					case "body":
						return movedResponse(i, "\x00\x00\x00\x03d"), nil
					case "partial":
						return movedResponse(i, "\x00\x00\x00\x03uvw\x00\x00\x00\x03d"), nil
					}
					return nil, net.ErrClosed
				})}
				paths := movePaths(t, false, func(i int, r *http.Request) (*http.Response, error) {
					current = b2
					return movedResponse(i, prefix), nil
				})
				c = moveClient(paths, func() *Uplink { return current })
				ep := new(memory)
				err := c.downloadFlow(ctx, ep)
				if name == "denied" || name == "cancel" {
					if err == nil || count != 1 || ep.dst.String() != "abc" {
						t.Errorf("replayed after denial or cancellation %d %q %v", count, ep.dst.String(), err)
					}
					return
				}
				want := "abcdef"
				if name == "partial" {
					want = "abcuvwdef"
				}
				if err != nil || ep.dst.String() != want || c.attached.Load() != current || c.confirmed.Load() != uint64(len(want)-3) {
					t.Fatalf("cursor %q, attempts %d, confirmed %d, err %v", ep.dst.String(), count, c.confirmed.Load(), err)
				}
			})
		})
	}
}

// Commit the data to a single real Session, then lose each of the
// first two replies on successive, differently ordered uplinks.
func TestUplinkRepeatedRequest(t *testing.T) {
	for _, name := range []string{"data", "EOF", "DELETE", "credit", "covered", "denied", "cancel"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				dst := &memory{src: bytes.NewReader([]byte("abc"))}
				s := NewSession(ctx, dst)
				defer s.Close()
				var c *Client
				var current *Uplink
				var attempts []int
				call := func(i int, r *http.Request) (*http.Response, error) {
					if r.Body == nil {
						r.Body = http.NoBody
					}
					defer r.Body.Close()
					r.ProtoMajor = 3 - i%2
					r.TLS = lateTLS()
					rec := httptest.NewRecorder()
					s.ServeHTTP(rec, r)
					res := rec.Result()
					res.TLS, res.ProtoMajor = r.TLS, r.ProtoMajor
					if r.Method == "HEAD" {
						res.Header.Set("Exchange-Connected", "1")
					}
					return res, nil
				}
				c3 := &Uplink{Preferred: 0, Paths: movePaths(t, false, func(i int, r *http.Request) (*http.Response, error) {
					attempts = append(attempts, 20+i)
					if i != 0 {
						if r.Body != nil {
							r.Body.Close()
						}
						return nil, net.ErrClosed
					}
					return call(i, r)
				})}
				b2 := &Uplink{Preferred: 1, Paths: movePaths(t, true, func(i int, r *http.Request) (*http.Response, error) {
					attempts = append(attempts, 10+i)
					if i != 3 {
						t.Errorf("wrong intermediate path %d", i)
					}
					res, _ := call(i, r)
					current = c3
					if name == "denied" {
						res.StatusCode = 403
						return res, nil
					}
					if name == "cancel" {
						cancel()
					}
					if name == "covered" {
						c.confirmCredit(3)
					}
					res.Body.Close()
					return nil, net.ErrClosed
				})}
				paths := movePaths(t, false, func(i int, r *http.Request) (*http.Response, error) {
					if r.Method == "HEAD" {
						return call(i, r)
					}
					attempts = append(attempts, i)
					res, _ := call(i, r)
					if res.StatusCode != 204 {
						t.Errorf("initial status %d", res.StatusCode)
					}
					res.Body.Close()
					current = b2
					return nil, net.ErrClosed
				})
				c = moveClient(paths, func() *Uplink { return current })
				if _, _, err := c.request(ctx, 1, "HEAD", "", nil, false); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				data := []byte("once")
				method, key := "PUT", "/0"
				credit := uint64(0)
				switch name {
				case "EOF":
					data = nil
				case "DELETE":
					if status := s.put(ctx, 0, nil, time.Time{}); status != 204 {
						t.Fatal(status)
					}
					data = nil
					method, key = "DELETE", ""
				case "covered", "credit":
					method, key, data, credit = "POST", "/flow/3", nil, 3
				}
				_, _, err := c.doWithCredit(ctx, method, key, data, credit)
				if name == "denied" || name == "cancel" || name == "covered" {
					if (err != nil) != (name != "covered") || len(attempts) != 2 || name == "denied" && !errors.Is(err, errRejected) {
						t.Errorf("replayed terminal or covered request %v %v", attempts, err)
					}
					return
				}
				if err != nil || !bytes.Equal(dst.dst.Bytes(), data) || len(attempts) != 3 || attempts[2] != 20 {
					t.Fatalf("paths %v bytes %q err %v", attempts, dst.dst.String(), err)
				}
			})
		})
	}
}
