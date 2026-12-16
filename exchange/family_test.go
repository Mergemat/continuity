package exchange

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestMissedHeartbeat(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		delay, reserve, want time.Duration
		gets                 int32
		wins                 uint64
	}{
		{"normal", 2 * time.Second, 0, 2 * time.Second, 0, 0},
		{"idle", 2100 * time.Millisecond, 0, 5100 * time.Millisecond, 0, 0},
		{"headers only", 3500 * time.Millisecond, 0, 3500 * time.Millisecond, 0, 0},
		{"disabled", 3500 * time.Millisecond, 0, 3500 * time.Millisecond, 0, 0},
		{"non-managed", 3500 * time.Millisecond, 0, 3500 * time.Millisecond, 0, 0},
		{"single address", 3500 * time.Millisecond, 0, 3500 * time.Millisecond, 0, 0},
		{"custom stall", 3500 * time.Millisecond, 0, 3500 * time.Millisecond, 0, 0},
		{"partial", 3200 * time.Millisecond, 0, 3200 * time.Millisecond, 0, 0},
		{"legacy", 3500 * time.Millisecond, 0, 3500 * time.Millisecond, 0, 0},
		{"unconfirmed", 3500 * time.Millisecond, 0, 3500 * time.Millisecond, 0, 0},
		{"reserve", 30 * time.Second, 450 * time.Millisecond, 3400 * time.Millisecond, 1, 1},
		{"late reserve", 30 * time.Second, 2 * time.Second, 4950 * time.Millisecond, 1, 1},
		{"stale reserve", 5 * time.Second, 30 * time.Second, 5 * time.Second, 1, 0},
		{"both lost", 30 * time.Second, 30 * time.Second, 14950 * time.Millisecond, 1, 0},
		{"canceled", 30 * time.Second, 30 * time.Second, 3200 * time.Millisecond, 1, 0},
		{"late heartbeat", 3200 * time.Millisecond, 30 * time.Second, 6200 * time.Millisecond, 1, 0},
		{"late rejection", 30 * time.Second, 2 * time.Second, 4950 * time.Millisecond, 2, 0},
		{"switched", 3600 * time.Millisecond, 450 * time.Millisecond, 3600 * time.Millisecond, 1, 0},
		{"withdrawn", 3600 * time.Millisecond, 450 * time.Millisecond, 3600 * time.Millisecond, 1, 0},
		{"denied", 3600 * time.Millisecond, 0, 3600 * time.Millisecond, 1, 0},
		{"missing version", 3600 * time.Millisecond, 0, 3600 * time.Millisecond, 1, 0},
		{"double version", 3600 * time.Millisecond, 0, 3600 * time.Millisecond, 1, 0},
		{"wrong protocol", 3600 * time.Millisecond, 0, 3600 * time.Millisecond, 1, 0},
		{"truncated", 3600 * time.Millisecond, 0, 3600 * time.Millisecond, 1, 0},
		{"terminal", 3600 * time.Millisecond, 0, 3600 * time.Millisecond, 1, 0},
		{"oversize", 3600 * time.Millisecond, 0, 3600 * time.Millisecond, 1, 0},
		{"heartbeat", 3600 * time.Millisecond, 0, 3600 * time.Millisecond, 1, 0},
		{"invalid TLS", 3600 * time.Millisecond, 0, 3600 * time.Millisecond, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const first = "\x00\x00\x00\x03abc"
				const rest = "\x00\x00\x00\x03def\xff\xff\xff\xff"
				const beat = "\x00\x00\x00\x00"
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.name == "canceled" {
					time.AfterFunc(tc.want, cancel)
				}
				var gets, closed atomic.Int32
				var paths [4]Path
				var c *Client
				start := time.Now()
				for i := range paths {
					paths[i] = Path{Address: [2]string{"127.0.0.1:443", "[::1]:443"}[i/2], Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						h := make(http.Header)
						h.Set(flowHeader, flowVersion)
						res := &http.Response{Header: h, StatusCode: 200, ProtoMajor: 3 - i%2, TLS: testState()}
						held := func(d time.Duration, data string) io.Reader {
							return &heldFrame{r.Context(), d, strings.NewReader(data)}
						}
						var body io.Reader
						switch i {
						case 1:
							body = io.MultiReader(strings.NewReader(first), held(tc.delay, rest))
							switch tc.name {
							case "headers only":
								body = held(tc.delay, first+rest)
							case "partial":
								body = io.MultiReader(strings.NewReader(first+rest[:4]), held(tc.delay, rest[4:]))
							case "idle", "late heartbeat":
								body = io.MultiReader(strings.NewReader(first), held(tc.delay, beat), held(3*time.Second, rest))
							}
						case 3:
							if r.Method != "GET" || r.URL.Path != "/"+c.id+"/flow/3" || r.Host != paths[3].Address || r.Header.Get("Cache-Control") != "no-store" {
								t.Error("wrong cursor")
							}
							n := gets.Add(1)
							if n == 1 && time.Since(start) != 2950*time.Millisecond {
								t.Error("early dispatch", time.Since(start))
							}
							context.AfterFunc(r.Context(), func() { closed.Add(1) })
							body = io.MultiReader(strings.NewReader(rest[:4]), held(tc.reserve, rest[4:]))
							switch tc.name {
							case "heartbeat":
								body = strings.NewReader(beat + rest)
							case "invalid TLS":
								res.TLS = nil
							case "denied":
								res.StatusCode = http.StatusForbidden
							case "missing version":
								h.Del(flowHeader)
							case "double version":
								h.Add(flowHeader, flowVersion)
							case "wrong protocol":
								res.ProtoMajor = 3
							case "truncated":
								body = strings.NewReader(rest[:5])
							case "terminal":
								body = strings.NewReader(rest[7:])
							case "oversize":
								body = strings.NewReader("\x7f\xff\xff\xff")
							case "late rejection":
								if n == 1 {
									body = held(tc.reserve, beat)
								} else {
									body = strings.NewReader(rest)
								}
							}
						default:
							if tc.name != "both lost" || i != 2 {
								t.Error("unexpected retry", i)
							}
							body = strings.NewReader(rest)
						}
						res.Body = io.NopCloser(body)
						return res, nil
					})}
				}
				c = NewDualClient([2]Path(paths[:2]), [2]Path(paths[2:]), 12*time.Second)
				c.active.Store(1)
				c.Stall, c.HedgeFrames, c.PreferH2, c.TraceDownload = 4*time.Second, tc.name != "disabled", tc.name != "non-managed", true
				switch tc.name {
				case "single address":
					c.paths = c.paths[:2]
				case "custom stall":
					c.Stall = 6 * time.Second
				case "switched":
					time.AfterFunc(3100*time.Millisecond, func() { c.active.Store(0) })
				case "withdrawn":
					time.AfterFunc(3100*time.Millisecond, func() { c.disable(3) })
				}
				c.streaming.Store(true)
				for _, i := range []int{1, 3} {
					c.ready[i].Store(i == 1 || tc.name != "unconfirmed")
					c.negotiated[i].Store(i == 1 || tc.name != "legacy")
				}
				if tc.name == "both lost" {
					c.ready[2].Store(true)
					c.negotiated[2].Store(true)
				}
				dst := new(memory)
				err := c.downloadFlow(ctx, dst)
				synctest.Wait()
				expected := "abcdef"
				if tc.name == "canceled" {
					expected = "abc"
					if err != context.Canceled {
						t.Error("missed cancellation", err)
					}
				} else if err != nil {
					t.Error(err)
				}
				if c.received.Load() != uint64(len(expected)) || dst.dst.String() != expected {
					t.Error("wrong delivery", dst.dst.String())
				}
				if got := time.Since(start); got != tc.want {
					t.Errorf("elapsed %s, want %s", got, tc.want)
				}
				if tc.wins > 0 && (c.hedgeWait.Load() != 2950 || c.Active() != 3) {
					t.Error("missing winner or delay", c.Active(), c.hedgeWait.Load())
				}
				if gets.Load() != tc.gets || closed.Load() != tc.gets || c.hedgeWins.Load() != tc.wins {
					t.Fatal("attempts, releases, wins", gets.Load(), closed.Load(), c.hedgeWins.Load())
				}
			})
		})
	}
}

// A comparison in progress excludes an early family GET and vice versa.
// A failed comparison GET spends the slot. A receipt alone does not.
func TestMissedHeartbeatComparison(t *testing.T) {
	for _, mode := range []string{"during", "after", "family first", "receipt timeout"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var attempts, closed atomic.Int32
				var timedOut atomic.Bool
				var paths [4]Path
				want := 0
				if mode == "family first" || mode == "receipt timeout" {
					want = 3
				}
				for i := range paths {
					paths[i] = Path{Address: [2]string{"127.0.0.1:443", "[::1]:443"}[i/2], Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						if mode == "receipt timeout" && r.Method == "POST" {
							if i != 0 || !strings.HasSuffix(r.URL.Path, "/flow/7") {
								t.Error("unexpected receipt", i)
							}
							<-r.Context().Done()
							timedOut.Store(true)
							return nil, r.Context().Err()
						}
						if i != want || !strings.HasSuffix(r.URL.Path, "/flow/7") {
							t.Error("unexpected comparison", i)
						}
						if r.Method == "POST" {
							return &http.Response{StatusCode: 204, ProtoMajor: 3, TLS: testState(), Body: http.NoBody}, nil
						}
						attempts.Add(1)
						defer closed.Add(1)
						<-r.Context().Done()
						return nil, r.Context().Err()
					})}
				}
				c := NewDualClient([2]Path(paths[:2]), [2]Path(paths[2:]), 12*time.Second)
				c.History = new(PathHistory)
				c.Stall, c.HedgeFrames, c.PreferH2 = 4*time.Second, true, true
				c.active.Store(1)
				c.streaming.Store(true)
				c.received.Store(7)
				for i := range paths {
					c.ready[i].Store(true)
					c.negotiated[i].Store(true)
				}
				w := c.watch(1, true, cancel)
				w.enableRecovery(&frameRace{parent: ctx, minCursor: 1})
				w.advance(false, false)
				switch mode {
				case "family first":
					time.Sleep(3100 * time.Millisecond)
				case "during":
					time.Sleep(2600 * time.Millisecond)
				}
				w.compareThroughput(2 * time.Second)
				if mode == "after" || mode == "receipt timeout" {
					time.Sleep(3200 * time.Millisecond)
				} else {
					time.Sleep(400 * time.Millisecond)
				}
				w.pause()
				cancel()
				synctest.Wait()
				if mode == "receipt timeout" && !timedOut.Load() {
					t.Fatal("missing receipt timeout")
				}
				if attempts.Load() != 1 || closed.Load() != 1 || c.frameHedges.Load() != 1 {
					t.Fatal("unexpected overlap", attempts.Load(), closed.Load(), c.frameHedges.Load())
				}
			})
		})
	}
}
