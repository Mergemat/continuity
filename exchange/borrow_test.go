package exchange

import (
	"net/http"
	"testing"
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
