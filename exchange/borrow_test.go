package exchange

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

type testOpening struct {
	http.RoundTripper
	live bool
}

func (t *testOpening) Borrowing() bool  { return t.live }
func (t *testOpening) WithdrawOpening() { t.live = false }

func TestBorrowPostWatch(t *testing.T) {
	for _, mode := range []string{"silence", "progress", "prefix", "blocks", "expired", "retry", "standby", "before_header"} {
		t.Run(mode, func(t *testing.T) {
			c := NewClient([2]Path{{Address: "local", Transport: http.DefaultTransport}, {Address: "local", Transport: http.DefaultTransport}}, 12*time.Second)
			c.History = &PathHistory{}
			o := &testOpening{live: true}
			if !c.BindOpening(OpeningHint{address: "local"}, func(f http.RoundTripper) StartupTransport { return o }) {
				t.Fatal("bind")
			}
			c.streaming.Store(mode != "prefix")
			c.negotiated[0].Store(mode != "blocks")
			c.ready[0].Store(mode != "before_header")
			timer := time.NewTimer(time.Hour)
			defer timer.Stop()
			canceled := false
			w := &watchdog{client: c, path: 0, last: time.Now().Add(-5 * time.Second), interval: 4 * time.Second, cancel: func() { canceled = true }, timer: timer}
			switch mode {
			case "expired":
				o.live = false
			case "progress":
				w.partial = w.last
				w.last = time.Now()
			case "retry":
				w.interval = c.timeout
				w.replaying = true
			case "standby":
				c.negotiated[1].Store(true)
				c.ready[1].Store(true)
			case "prefix":
				c.prefixWatch.Store(w)
			}
			w.tick()
			want := mode == "silence" || mode == "standby"
			if canceled != want || w.fired != want || (c.stalls.Load() != 0) != want {
				t.Fatalf("cancel=%v stalls=%d", canceled, c.stalls.Load())
			}
			if !want {
				return
			}
			var tried attempts
			got, ok := c.retry(0, &tried)
			if !ok || o.live || (got == 1) != (mode == "standby") {
				t.Fatal("wrong replay")
			}
			if _, ok := c.retry(got, &tried); ok {
				t.Fatal("retry budget bypass")
			}
		})
	}
}

func TestBindOpeningScope(t *testing.T) {
	paths := func(addr string) [2]Path {
		p := Path{Address: addr, Transport: http.DefaultTransport}
		return [2]Path{p, p}
	}
	for _, mode := range []string{"first", "alternate", "no proof", "unrelated", "no history", "used", "disabled", "backoff", "blocks", "preferred stream", "preferred address", "no transport", "no wrapper", "nil wrapper result"} {
		t.Run(mode, func(t *testing.T) {
			c := NewDualClient(paths("local"), paths("other"), time.Second)
			h := &PathHistory{}
			c.History = h
			hint := OpeningHint{address: "local"}
			tr := &testOpening{live: true}
			wrap := func(f http.RoundTripper) StartupTransport {
				if f != http.DefaultTransport {
					t.Fatal("wrong fallback")
				}
				tr.RoundTripper = f
				return tr
			}
			want := -1
			switch mode {
			case "first":
				want = 0
			case "alternate":
				hint.address = "other"
				want = 2
			case "no proof":
				hint = OpeningHint{}
			case "unrelated":
				hint.address = "third"
			case "no history":
				c.History = nil
			case "used":
				c.once.Store(true)
			case "disabled":
				c.disable(0)
			case "backoff":
				c.noteSlow(0)
			case "blocks":
				c.BlocksOnly = true
			case "preferred stream":
				h.last = 1
				h.startUntil[1] = time.Now().Add(time.Hour)
			case "preferred address":
				h.last = 2
				h.startUntil[2] = time.Now().Add(time.Hour)
			case "no transport":
				c.paths[0].Transport = nil
			case "no wrapper":
				wrap = nil
			case "nil wrapper result":
				wrap = func(http.RoundTripper) StartupTransport { return nil }
			}
			last, until := h.last, h.startUntil
			before := append([]Path(nil), c.paths...)
			if c.BindOpening(hint, wrap) != (want >= 0) {
				t.Fatal("wrong decision")
			}
			if want < 0 {
				if c.opening != nil || tr.RoundTripper != nil {
					t.Fatal("rejected opening retained")
				}
			} else {
				if got, ok := c.StartPath(); !ok || got != want || c.BindOpening(hint, wrap) {
					t.Fatal("misplaced opening or second bind")
				}
				if c.paths[want].Transport != tr {
					t.Fatal("wrapper missing")
				}
			}
			if last != h.last || until != h.startUntil {
				t.Fatal("seeded shared history without a target")
			}
			for i := range before {
				if i != want && before[i].Transport != c.paths[i].Transport {
					t.Fatalf("modified path %d", i)
				}
			}
		})
	}
}

type retainingOpening struct {
	testOpening
	hint  OpeningHint
	until time.Time
}

func (o *retainingOpening) RetainOpening(h OpeningHint, until time.Time) { o.hint, o.until = h, until }

func TestOpeningDelivery(t *testing.T) {
	for _, mode := range []string{"healthy", "stale", "small", "slow", "low rate", "retry", "switched", "stalled", "raced", "manual", "moved", "no prefix", "different proof", "penalty", "live H2", "faster H2", "later H2", "later v6"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			h := &PathHistory{}
			newClient := func() *Client {
				a, b := Path{Address: "primary", Transport: http.DefaultTransport}, Path{Address: "alternate", Transport: http.DefaultTransport}
				c := NewDualClient([2]Path{a, a}, [2]Path{b, b}, 10*time.Second)
				c.History = h
				c.PreferH2 = true
				return c
			}
			c := newClient()
			o := &retainingOpening{testOpening: testOpening{live: true}}
			wrap := func(http.RoundTripper) StartupTransport { return o }
			if !c.BindOpening(OpeningHint{address: "primary"}, wrap) {
				t.Fatal("initial opening rejected")
			}
			c.started.Store(true)
			c.received.Store(flowCredit)
			c.samples[0] = bulkSample{at: now, kbps: 10000}
			eligible := false
			switch mode {
			case "stale":
				c.samples[0].at = now.Add(-renewalLifetime)
			case "small":
				c.received.Store(flowCredit - 1)
			case "slow":
				c.samples[0].slow = true
			case "low rate":
				c.samples[0].kbps = renewalKbps - 1
			case "retry":
				c.retries.Add(1)
			case "switched":
				c.slowSwitches.Add(1)
			case "stalled":
				c.stalls.Add(1)
			case "raced":
				c.hedgeWins.Add(1)
			case "manual":
				c.SlowDownloadKbps = 200
			case "moved":
				c.attached.Store(&Uplink{})
			case "no prefix":
				c.started.Store(false)
			default:
				eligible = true
			}
			c.rememberSuccess()
			c.retainOpening()
			if !eligible {
				if !o.until.IsZero() {
					t.Fatal("ineligible flow extended the offer")
				}
				return
			}
			if !o.until.Equal(now.Add(renewalLifetime)) || o.hint.address != "primary" {
				t.Fatal("wrong delivery deadline or grant")
			}
			for i := range h.startUntil {
				h.startUntil[i] = now.Add(time.Minute)
			}
			if i, ok := newClient().StartPath(); !ok || i != 1 {
				t.Fatal("delivery changed the default for unrelated sockets")
			}
			switch mode {
			case "different proof":
				h.bulk[0].at = now.Add(time.Millisecond)
			case "penalty":
				h.until[0] = now.Add(time.Minute)
			case "live H2":
				h.live[0] = &liveWinner{path: 1, until: now.Add(time.Minute)}
			case "faster H2":
				h.bulk[1] = bulkSample{at: now, kbps: 24000}
			case "later H2":
				h.last = 1
			case "later v6":
				h.last = 2
			}
			c = newClient()
			if got := c.BindOpening(o.hint, wrap); got != (mode == "healthy") {
				t.Fatalf("renewed=%v", got)
			}
			if mode == "healthy" {
				if i, ok := c.StartPath(); !ok || i != 0 {
					t.Fatal("lost renewed opening")
				}
			} else if c.opening != nil {
				t.Fatal("refused opening still active")
			}
		})
	}
}

func TestOpeningPendingHead(t *testing.T) {
	for _, mode := range []string{"resumed", "denied cursor", "unverified cursor", "no history", "different authority", "no prefix", "no data", "canceled", "no stall", "manual", "denied HEAD", "identity failure", "penalty", "expired", "busy", "moved", "disabled", "HEAD stuck", "fresh grant"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var c *Client
				calls := 0
				peer := Path{Address: "local", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					calls++
					if r.Method != "GET" || r.Host != "local" || r.URL.Path != "/"+c.id+"/flow/3" || r.Body != nil || r.Header.Get("Exchange-Target") != "" {
						t.Fatal("wrong cursor recovery")
					}
					res := movedResponse(1, "\x00\x00\x00\x03def\xff\xff\xff\xff")
					if mode == "denied cursor" {
						res.StatusCode = 403
					}
					if mode == "unverified cursor" {
						res.TLS = nil
					}
					return res, nil
				})}
				old := &testOpening{live: true, RoundTripper: roundTrip(func(*http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF })}
				c = NewClient([2]Path{{Address: "local", Transport: old}, peer}, time.Second)
				c.History = &PathHistory{}
				c.History.rememberStart(1)
				c.opening = &startupPath{index: 0, transport: old, delivered: time.Now()}
				c.target = "192.0.2.2:443"
				c.PreferH2 = true
				c.started.Store(true)
				c.streaming.Store(true)
				c.ready[0].Store(true)
				c.negotiated[0].Store(true)
				c.received.Store(3)
				c.stalls.Store(1)
				switch mode {
				case "no history":
					c.History = &PathHistory{}
				case "different authority":
					c.paths[1].Address = "other"
				case "expired":
					c.History.startUntil[1] = time.Now().Add(-time.Second)
				case "fresh grant":
					c.opening.delivered = time.Time{}
				case "penalty":
					c.noteSlow(1)
				case "manual":
					c.SlowDownloadKbps = 180
				}
				head, s := c.openingHead(ctx, 1)
				if s == nil {
					switch mode {
					case "no history", "different authority", "expired", "penalty", "manual", "fresh grant":
						return
					}
					t.Fatal("missing standby")
				}
				defer s.cancel()
				switch mode {
				case "canceled":
					cancel()
				case "moved":
					c.attached.Store(&Uplink{})
				case "disabled":
					c.disable(1)
				case "no prefix":
					c.started.Store(false)
				case "no stall":
					c.stalls.Store(0)
				case "no data":
					c.received.Store(0)
				case "busy":
					old.live = false
				}
				switch mode {
				case "HEAD stuck":
				case "denied HEAD":
					s.done <- errRejected
				case "identity failure":
					s.done <- errors.New("unverified peer")
				default:
					go func() { <-head.Done(); s.done <- head.Err() }()
				}
				if mode != "resumed" && mode != "denied cursor" && mode != "unverified cursor" {
					if c.retirePendingHead(ctx, 0) || calls != 0 {
						t.Fatal("ineligible standby used")
					}
					return
				}
				ep := new(memory)
				err := c.downloadFlow(ctx, ep)
				if calls != 1 || old.live {
					t.Fatal("incorrect number of attempts or stale carrier")
				}
				if mode == "resumed" {
					if err != nil || c.Active() != 1 || ep.dst.String() != "def" {
						t.Fatalf("resume failed %v", err)
					}
				} else if !errors.Is(err, errRejected) || ep.dst.Len() != 0 || c.ready[1].Load() {
					t.Fatal("adopted denied cursor")
				}
			})
		})
	}
}
