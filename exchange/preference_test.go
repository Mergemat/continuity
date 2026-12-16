package exchange

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

func TestManagedOpeningRace(t *testing.T) {
	const ms = time.Millisecond
	for _, tc := range []struct {
		name         string
		managed      bool
		h3, h2, wait time.Duration
		want         int
	}{
		{"default", false, 150, 220, 150, 0},
		{"close race", true, 150, 220, 220, 1},
		{"stream first", true, 130, 75, 75, 1},
		{"slow stream", true, 150, 350, 250, 0},
		{"short path", true, 12, 160, 20, 0},
		{"max wait", true, 750, 2000, 1100, 0},
		{"failure releases race", true, 150, -180, 180, 0},
		{"silent stream", true, 90, 0, 150, 0},
		{"penalized", true, 150, 200, 150, 0},
		{"recent quic only", true, 150, 200, 150, 0},
		{"canceled", true, 150, 210, 175, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				route := func(proto int, delay time.Duration) Path {
					return Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						if delay == 0 {
							<-r.Context().Done()
							return nil, r.Context().Err()
						}
						select {
						case <-r.Context().Done():
							return nil, r.Context().Err()
						case <-time.After(delay.Abs() * ms):
						}
						if delay < 0 {
							return nil, errors.New("offline")
						}
						h := http.Header{}
						AdvertiseStart(h)
						h.Set("Exchange-Connected", "1")
						return &http.Response{ProtoMajor: proto, TLS: testState(), Header: h, StatusCode: 200, Body: http.NoBody}, nil
					})}
				}
				c := NewClient([2]Path{route(3, tc.h3), route(2, tc.h2)}, 12*time.Second)
				c.target, c.PreferH2, c.History = "example.test:443", tc.managed, new(PathHistory)
				switch tc.name {
				case "penalized":
					c.noteSlow(1)
				case "recent quic only":
					c.rememberStart(0)
				case "canceled":
					time.AfterFunc(175*ms, cancel)
				}
				then := time.Now()
				err := c.open(ctx, nil)
				if dt := time.Since(then); dt != tc.wait*ms {
					t.Fatalf("waited %v, want %v", dt, tc.wait*ms)
				}
				if tc.want < 0 {
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("lost cancellation: %v", err)
					}
				} else if err != nil || c.Active() != tc.want {
					t.Fatalf("chose %d, want %d, error %v", c.Active(), tc.want, err)
				}
				cancel()
				synctest.Wait()
			})
		})
	}
}

func TestManagedStartPathUsesLocalEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := new(PathHistory)
		c := NewDualClient([2]Path{}, [2]Path{}, 12*time.Second)
		c.History = h
		h.last = 2
		check := func(want int) {
			t.Helper()
			i, ok := c.StartPath()
			if ok != (want >= 0) || ok && i != want {
				t.Fatalf("have %d,%v, want %d", i, ok, want)
			}
		}
		check(-1)
		for i := range c.paths {
			c.rememberStart(i)
		}
		check(2)
		c.PreferH2 = true
		check(3) // same address as the last useful transport
		h.bulk[3] = bulkSample{at: time.Now(), kbps: 1000, slow: true, tryPeer: true}
		check(3)
		h.bulk[2] = bulkSample{at: time.Now(), kbps: 1800}
		check(2)
		time.Sleep(31 * time.Second)
		check(3)
		c.noteSlow(3)
		check(2)
		c.disable(2)
		check(1)
		time.Sleep(time.Minute)
		check(-1)
	})
}

func TestManagedPathRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewClient([2]Path{}, 12*time.Second)
		c.PreferH2 = true
		c.History = new(PathHistory)
		check := func(want int) {
			t.Helper()
			if i, ok := c.StartPath(); !ok || i != want {
				t.Fatalf("have %d %v, want %d", i, ok, want)
			}
		}
		c.rememberStart(0)
		c.rememberStart(1)
		check(1)
		older := time.Now()
		time.Sleep(time.Second)
		c.rememberStart(1)
		c.forgetStart(1, older)
		check(1)
		c.forgetStart(1, time.Now())
		check(0)
		c.rememberStart(1)
		check(1)
		c.active.Store(0)
		c.received.Store(512)
		c.rememberSuccess()
		check(0)
		time.Sleep(16 * time.Second)
		check(1)
		c.received.Store(2 * paceWindow)
		c.rememberSuccess()
		check(1)
		c.noteSlow(1)
		check(0)
		c.noteSlow(0)
		c.active.Store(1)
		c.rememberSuccess()
		check(1)
		if !time.Now().Before(c.History.until[0]) {
			t.Fatal("cleared penalty on unproven peer")
		}
	})
}
