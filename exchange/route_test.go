package exchange

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func localDialError(code syscall.Errno) error {
	return &net.OpError{Op: "dial", Net: "tcp4", Addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}, Err: os.NewSyscallError("connect", code)}
}

func TestRouteError(t *testing.T) {
	for _, tc := range []struct {
		err error
		ok  bool
	}{
		{localDialError(syscall.ENETUNREACH), true}, {localDialError(syscall.ENETDOWN), true},
		{localDialError(syscall.EHOSTUNREACH), false}, {localDialError(syscall.ECONNREFUSED), false},
		{localDialError(syscall.ETIMEDOUT), false}, {localDialError(syscall.EADDRNOTAVAIL), false},
		{context.DeadlineExceeded, false}, {syscall.ENETUNREACH, false},
	} {
		if localNoRoute(tc.err, "127.0.0.1:443") != tc.ok || localNoRoute(tc.err, "127.0.0.1:444") {
			t.Fatal(tc.err)
		}
	}
}

func TestRouteEvidence(t *testing.T) {
	for _, tc := range []struct {
		name            string
		checks, seconds int
		ok              bool
	}{
		{"complete", 1, 6, true}, {"credit", 1, 6, true}, {"no hint", 0, 12, false}, {"stale", 0, 12, false},
		{"own open", 0, 12, false}, {"wrong family", 0, 12, false}, {"old recovered", 0, 7, true},
		{"unverified hint", 0, 12, false}, {"late hint", 0, 12, false}, {"delayed", 1, 6, true},
		{"heartbeat", 1, 7, true}, {"incomplete", 1, 7, true}, {"slow proof", 1, 7, true},
		{"old denied", 1, 6, false}, {"new denied", 1, 6, false}, {"wrong pin", 1, 6, false},
		{"no body", 1, 12, false}, {"old failed", 1, 12, false}, {"late route failure", 1, 8, true}, {"alternate reset", 1, 7, true}, {"queue", 1, 8, true}, {"capacity", 0, 12, false}, {"lost evidence", 0, 12, false}, {"canceled", 1, 7, false}, {"denied credit", 1, 6, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				credit := strings.Contains(tc.name, "credit")
				start := time.Now()
				var paths [4]Path
				var c *Client
				var old, checks atomic.Int32
				const suffix = "\x00\x00\x00\x03def\xff\xff\xff\xff"
				for i := range paths {
					addr := [2]string{"127.0.0.1:443", "[::1]:443"}[i/2]
					paths[i] = Path{Address: addr, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						h := make(http.Header)
						h.Set(flowHeader, flowVersion)
						res := &http.Response{StatusCode: 200, ProtoMajor: 3 - i%2, TLS: lateTLS(), Header: h, Body: io.NopCloser(strings.NewReader(suffix))}
						if credit {
							res.StatusCode = 204
							res.Body = http.NoBody
						}
						if i == 1 {
							if old.Add(1) == 1 {
								if credit {
									return nil, io.EOF
								}
								res.Body = io.NopCloser(strings.NewReader("\x00\x00\x00\x03abc\x00\x00\x00\x03d"))
								return res, nil
							}
							switch tc.name {
							case "old recovered", "heartbeat", "incomplete", "slow proof", "wrong pin", "old failed", "late route failure", "alternate reset":
								select {
								case <-r.Context().Done():
									return nil, r.Context().Err()
								case <-time.After(7 * time.Second):
								}
								if tc.name == "old failed" || tc.name == "late route failure" {
									return nil, syscall.ENETUNREACH
								}
								return res, nil
							}
							<-r.Context().Done()
							if tc.name == "old denied" {
								res.StatusCode = 403
								return res, nil
							}
							return nil, r.Context().Err()
						}
						if i != 3 || r.URL.Path != "/"+c.id+"/flow/3" || r.Body != nil || r.Header.Get("Exchange-Target") != "" || r.Method != "GET" && !credit || credit && r.Method != "POST" {
							t.Error("unexpected alternate request")
						}
						checks.Add(1)
						switch tc.name {
						case "heartbeat":
							res.Body = io.NopCloser(strings.NewReader("\x00\x00\x00\x00"))
						case "incomplete":
							res.Body = io.NopCloser(strings.NewReader("\x00\x00\x00\x03d"))
						case "slow proof", "no body", "canceled", "old failed":
							res.Body = io.NopCloser(&heldFrame{r.Context(), time.Minute, strings.NewReader(suffix)})
						case "late route failure":
							time.Sleep(2 * time.Second)
						case "alternate reset":
							return nil, syscall.ECONNRESET
						case "new denied", "denied credit":
							res.StatusCode = 403
						case "wrong pin":
							return nil, &tls.CertificateVerificationError{Err: errors.New("wrong peer")}
						}
						return res, nil
					})}
				}
				c = NewDualClient([2]Path(paths[:2]), [2]Path(paths[2:]), 12*time.Second)
				c.History = new(PathHistory)
				c.PreferH2 = true
				c.Stall = 4 * time.Second
				c.target = "192.0.2.1:443"
				c.active.Store(1)
				c.streaming.Store(true)
				c.ready[1].Store(true)
				c.negotiated[1].Store(true)
				c.established = start.Add(-time.Minute)
				c.unreachable[2].Store(true)
				c.unreachable[3].Store(true)
				sibling := NewDualClient([2]Path(paths[:2]), [2]Path(paths[2:]), 12*time.Second)
				sibling.History = c.History
				sibling.openedAt = start
				if tc.name == "own open" {
					sibling.openedAt = c.established.Add(-time.Second)
				}
				sibling.ready[3].Store(true)
				sibling.negotiated[3].Store(true)
				hint := func() {
					resp := &http.Response{StatusCode: 200, TLS: lateTLS(), ProtoMajor: 2, Header: make(http.Header)}
					resp.Header.Set(flowHeader, flowVersion)
					if tc.name == "unverified hint" {
						resp.TLS = nil
					}
					if tc.name == "wrong family" {
						sibling.paths[3].Address = "127.0.0.1:444"
					}
					sibling.noteOpening(1, nil, localDialError(syscall.ENETUNREACH))
					sibling.noteOpening(3, resp, nil)
					if tc.name == "stale" {
						sibling.History.mu.Lock()
						sibling.History.routes.last[3].at = start.Add(-30 * time.Second)
						sibling.History.mu.Unlock()
					}
				}
				switch tc.name {
				case "capacity", "queue", "lost evidence":
					hint()
					slots := c.routeSlots(1, 3)
					if slots == nil || cap(slots) != 4 {
						t.Fatal("invalid pool bound")
					}
					for range cap(slots) {
						slots <- struct{}{}
					}
					if tc.name != "capacity" {
						time.AfterFunc(8*time.Second, func() {
							if tc.name == "lost evidence" {
								sibling.noteOpening(3, nil, io.EOF)
							}
							<-slots
						})
					}
				case "no hint":
				case "late hint":
					time.AfterFunc(7*time.Second, hint)
				case "delayed":
					time.AfterFunc(5*time.Second, hint)
				case "old recovered":
					hint()
					time.AfterFunc(5*time.Second, func() {
						resp := &http.Response{StatusCode: 200, TLS: lateTLS(), ProtoMajor: 2, Header: make(http.Header)}
						resp.Header.Set(flowHeader, flowVersion)
						sibling.ready[1].Store(true)
						sibling.negotiated[1].Store(true)
						sibling.noteOpening(1, resp, nil)
					})
				case "canceled":
					hint()
					time.AfterFunc(7*time.Second, cancel)
				default:
					hint()
				}
				ep := new(memory)
				var err error
				if credit {
					c.received.Store(3)
					_, _, err = c.doWithCredit(ctx, "POST", "/flow/3", nil, 3)
					if c.Active() != 1 || c.ready[3].Load() {
						t.Fatal("credit promoted unproven path")
					}
				} else {
					err = c.downloadFlow(ctx, ep)
					want := "abc"
					if tc.ok {
						want = "abcdef"
					}
					if ep.dst.String() != want {
						t.Fatalf("delivered %q", ep.dst.String())
					}
					moved := tc.name == "complete" || tc.name == "delayed" || tc.name == "late route failure" || tc.name == "queue"
					if (c.Active() == 3) != moved || c.ready[3].Load() != moved {
						t.Fatal("switched without proof")
					}
				}
				if (err == nil) != tc.ok || old.Load() != 2 || int(checks.Load()) != tc.checks || time.Since(start) != time.Duration(tc.seconds)*time.Second {
					t.Fatal("outcome", err, old.Load(), checks.Load(), time.Since(start))
				}
				if (tc.name == "wrong pin" || strings.Contains(tc.name, "denied")) && !errors.Is(err, errRejected) {
					t.Fatal("lost rejection", err)
				}
			})
		})
	}
}
