package exchange

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestPrefixStandbyTiming(t *testing.T) {
	const ms = time.Millisecond
	for _, tc := range []struct {
		mode                   string
		standby, primary, want time.Duration
		stall, success         bool
	}{
		{"before-watch", 0, 0, 450, true, false},
		{"dead", 120, 0, 450, true, false},
		{"dead-long", 240, 0, 480, true, false},
		{"dead-upper", 750, 0, 1200, true, false},
		{"standby-late", 1700, 0, 1700, true, false},
		{"healthy-primary", 110, 420, 420, false, true},
		{"slow-primary", 120, 510, 450, true, false},
		{"slow-both", 630, 1050, 1050, false, true},
		{"same-target-slow", 1700, 1600, 1600, false, true},
		{"missing-target", 120, 0, 12000, false, false},
		{"missing-version", 120, 0, 12000, false, false},
		{"missing-flow", 120, 0, 12000, false, false},
		{"bad-certificate", 120, 0, 12000, false, false},
		{"legacy", 120, 0, 12000, false, false},
		{"no-matching-status", 120, 0, 12000, false, false},
		{"no-standby", 0, 0, 12000, false, false},
		{"no-target", 120, 0, 12000, false, false},
		{"disabled", 120, 0, 12000, false, false},
		{"dropped-standby", 120, 0, 12000, false, false},
		{"short-stall", 120, 0, 320, true, false},
		{"cancel", 120, 0, 180, false, false},
		{"deadline", 120, 0, 180, false, false},
		{"isolated-reset", 120, 0, 220, false, false},
		{"reject", 120, 0, 220, false, false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				parent, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.mode == "deadline" {
					var stop context.CancelFunc
					parent, stop = context.WithTimeout(parent, 180*ms)
					defer stop()
				}
				if tc.mode == "cancel" {
					time.AfterFunc(180*ms, cancel)
				}
				var posts atomic.Int32
				transport := func(standby bool) roundTrip {
					return func(r *http.Request) (*http.Response, error) {
						h := make(http.Header)
						h.Set(flowHeader, flowVersion)
						h.Set(startHeader, startVersion)
						h.Set("Exchange-Connected", "1")
						res := &http.Response{Header: h, Body: http.NoBody, ProtoMajor: 3, TLS: testState(), StatusCode: 200}
						if standby {
							if r.Method != "HEAD" || tc.mode == "no-standby" {
								return nil, errors.New("standby unavailable")
							}
							select {
							case <-time.After(tc.standby * ms):
							case <-r.Context().Done():
								return nil, r.Context().Err()
							}
							switch tc.mode {
							case "missing-target":
								h.Del("Exchange-Connected")
							case "missing-version":
								h.Set(startHeader, "unknown")
							case "missing-flow":
								h.Del(flowHeader)
							case "bad-certificate":
								res.TLS = nil
							case "no-matching-status":
								res.StatusCode = 429
							case "legacy":
								res.ProtoMajor = 1
							}
							return res, nil
						}
						if r.Method == "HEAD" {
							return nil, errors.New("don't reopen primary")
						}
						posts.Add(1)
						if tc.mode == "isolated-reset" || tc.mode == "reject" {
							time.Sleep(220 * ms)
							if tc.mode == "reject" {
								res.StatusCode = 403
								return res, nil
							}
							return nil, errors.New("one stream failed")
						}
						if tc.primary != 0 {
							select {
							case <-time.After(tc.primary * ms):
								return res, nil
							case <-r.Context().Done():
								return nil, r.Context().Err()
							}
						}
						<-r.Context().Done()
						return nil, r.Context().Err()
					}
				}
				c := NewClient([2]Path{{Address: "localhost", Transport: transport(false)}, {Address: "localhost", Transport: transport(true)}}, 12*time.Second)
				c.Stall = 4 * time.Second
				c.History = new(PathHistory)
				c.rememberStart(0)
				c.target = "site.test:443"
				if tc.mode == "disabled" {
					c.Stall = 0
				}
				if tc.mode == "no-target" {
					c.target = ""
				}
				if tc.mode == "short-stall" {
					c.Stall = 320 * ms
				}
				if tc.mode == "dropped-standby" {
					time.AfterFunc(200*ms, func() { c.disable(1) })
				}
				started := time.Now()
				var err error
				if tc.mode == "before-watch" {
					if _, _, err = c.request(parent, 1, "HEAD", "", nil, false); err != nil {
						t.Fatal(err)
					}
					err = c.start(parent, 0, []byte("test"))
				} else {
					err = c.open(parent, []byte("test"))
				}
				elapsed := time.Since(started)
				if c.first != nil {
					defer c.first.cancel()
					defer c.first.response.Body.Close()
				}
				cancel()
				synctest.Wait()
				slow := time.Now().Before(c.History.until[0])
				if tc.mode == "isolated-reset" && !c.History.startUntil[0].IsZero() {
					t.Fatal("reused a broken transport hint")
				}
				if (tc.mode == "deadline" || tc.mode == "cancel") && c.History.startUntil[0].IsZero() {
					t.Fatal("local cancellation removed a working hint")
				}
				if tc.mode == "reject" && !errors.Is(err, errRejected) {
					t.Error("rejection retried")
				}
				if tc.mode == "cancel" && !errors.Is(err, context.Canceled) || tc.mode == "deadline" && !errors.Is(err, context.DeadlineExceeded) {
					t.Error("lost parent cause", err)
				}
				if elapsed != tc.want*ms || (c.Stalls() > 0) != tc.stall || slow != tc.stall || c.StartedWithPrefix() != tc.success || posts.Load() != 1 {
					t.Errorf("elapsed=%v stall=%d penalized=%t prefix=%t posts=%d err=%v", elapsed, c.Stalls(), slow, c.StartedWithPrefix(), posts.Load(), err)
				}
			})
		})
	}
}
