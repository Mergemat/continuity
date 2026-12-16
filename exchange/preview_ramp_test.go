package exchange

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestPreviewRamp(t *testing.T) {
	// Each row describes one authenticated receipt and a cold peer.
	// The foreground moves during the receipt and again during the GET.
	for _, tt := range []struct {
		name                               string
		ms, rtt, receipt, shift, delivered int // times in ms, positions in pages
		legacy, skip, win                  bool
	}{
		{"burst during receipt", 480, 300, 3, 5, 7, false, false, true},
		{"fast recovery", 480, 220, 3, 0, 0, false, true, false},
		{"more than a burst", 480, 300, 4, 0, 0, false, true, false},
		{"recovered during preview", 480, 300, 3, 5, 11, false, false, false},
		{"cold last flight", 1075, 300, 0, 2, 4, false, false, true},
		{"old peer", 1075, 300, 0, 0, 4, true, false, false},
		{"short round trip", 1075, 120, 0, 0, 1, false, false, true},
		{"longer window", 1344, 330, 0, 2, 3, false, false, true},
		{"whole pages", 575, 300, 1, 4, 8, false, false, true},
		{"unfilled gap", 575, 300, 1, 4, 3, false, false, false},
		{"one page overlap", 1075, 180, 0, 0, 1, false, false, true},
		{"slow threshold", 1500, 330, 0, 0, 1, false, false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const initial = 13 * pageSize
				cursor := uint64(initial + tt.receipt*pageSize)
				rtt := time.Duration(tt.rtt) * time.Millisecond
				var c *Client
				var posts, gets int
				paths := [2]Path{{Address: "localhost"}, {Address: "localhost"}}
				paths[0].Transport = roundTrip(func(*http.Request) (*http.Response, error) {
					t.Fatal("unexpected foreground request")
					return nil, io.EOF
				})
				paths[1].Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
					res := &http.Response{Header: make(http.Header), StatusCode: 200, ProtoMajor: 2, TLS: testState(), Body: http.NoBody}
					time.Sleep(rtt)
					if req.Method == "POST" {
						posts++
						if !strings.HasSuffix(req.URL.Path, "/flow"+partKey(initial)) || req.ContentLength != 0 {
							t.Errorf("invalid receipt %v", req)
						}
						c.received.Store(cursor)
						res.StatusCode = 204
						return res, nil
					}
					gets++
					if req.Method != "GET" || !strings.HasSuffix(req.URL.Path, "/flow"+partKey(cursor)) || !exact(req.Header, previewHeader, "1") {
						t.Errorf("unexpected preview %v", req)
					}
					want := ""
					if tt.shift != 0 {
						want = strconv.Itoa(tt.shift * pageSize)
					}
					if got := req.Header.Get(offsetHeader); got != want {
						t.Errorf("offset %q, want %q", got, want)
					} else if got != "" {
						res.Header.Set(offsetHeader, got)
					}
					res.Header.Set(flowHeader, flowVersion)
					// The trailing frame arrives one RTT after the two full windows.
					// A verified offset already guarantees those windows exist.
					var reads []io.Reader
					for _, flight := range []struct {
						delay time.Duration
						pages int
					}{
						{rtt, 1}, {rtt, 1}, {40 * time.Millisecond, 1}, {rtt - 40*time.Millisecond, 3}, {rtt, 1},
					} {
						reads = append(reads, &heldFrame{req.Context(), flight.delay, bytes.NewReader(trialFrames(make([]byte, flight.pages*pageSize), false))})
					}
					res.Body = io.NopCloser(io.MultiReader(reads...))
					time.AfterFunc(2*rtt, func() { c.received.Store(cursor + uint64(min(3, tt.delivered)*pageSize)) })
					time.AfterFunc(5*rtt/2, func() { c.received.Store(cursor + uint64(tt.delivered*pageSize)) })
					return res, nil
				})
				c = NewClient(paths, 12*time.Second)
				c.PreferH2 = true
				c.History = new(PathHistory)
				for i := range paths {
					c.ready[i].Store(true)
					c.negotiated[i].Store(true)
				}
				c.canPreview[1].Store(!tt.legacy)
				c.received.Store(initial)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				h := &frameRace{parent: t.Context()}
				w := &watchdog{client: c, path: 0, last: time.Now(), race: h, cancel: func() {}}
				w.fetch(ctx, cancel, 1, initial, time.Now(), time.Duration(tt.ms)*time.Millisecond)
				if h.winner != nil {
					defer h.winner.response.Body.Close()
				}
				if posts != 1 || gets > 1 || (gets == 0) != tt.skip || (h.winner != nil) != tt.win {
					t.Fatalf("POST %d GET %d winner %v", posts, gets, h.winner != nil)
				}
				wantCredit := cursor
				if tt.skip {
					wantCredit = initial
				}
				if c.confirmed.Load() != wantCredit {
					t.Fatalf("confirmed %d, want %d", c.confirmed.Load(), wantCredit)
				}
				if tt.win && tt.shift != 0 {
					want := previewSample - (tt.delivered-tt.shift)*pageSize
					if h.winner.staged != want || h.winner.rollbackAfter == 0 {
						t.Fatalf("staged %d, want %d with rollback", h.winner.staged, want)
					}
				}
			})
		})
	}
}
