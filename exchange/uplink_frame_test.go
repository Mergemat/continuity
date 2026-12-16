package exchange

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// The old and replacement networks use the same literal gateway. The
// selected carrier authenticates the cursor but breaks mid-frame twice.
func TestUplinkFirstFrame(t *testing.T) {
	for _, tc := range []struct {
		mode    string
		calls   string
		seconds int
		ok      bool
	}{
		{"idle then data", "001", 0, true}, {"clean end", "001", 0, true},
		{"oversized", "001", 0, false}, {"truncated", "001", 6, false}, {"heartbeats", "001", 6, false},
		{"reset", "001", 0, true}, {"partial twice", "001", 0, true}, {"same carrier recovers", "00", 0, true},
		{"slow retry", "00", 8, true}, {"denied", "00", 0, false}, {"unproven", "00", 6, false}, {"legacy", "00", 6, false},
		{"disabled", "00", 6, false}, {"other address", "00", 6, false}, {"already tried", "011", 6, false},
		{"peer denied", "001", 0, false}, {"wrong protocol", "001", 0, false}, {"cancel", "001", 0, false},
		{"silent headers", "001", 6, false}, {"silent body", "001", 6, false}, {"short budget", "001", 12, false},
		{"next uplink", "001C", 0, true}, {"stale reply", "001C", 0, true}, {"new denial", "001", 0, false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const partial = "\x00\x00\x00\x03d"
				const suffix = "\x00\x00\x00\x03def\xff\xff\xff\xff"
				var c *Client
				var cur *Uplink
				var calls string
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				retired := make(chan struct{})
				u := &Uplink{Preferred: 0, Retired: retired}
				next := &Uplink{Preferred: 1, Paths: movePaths(t, false, func(i int, r *http.Request) (*http.Response, error) {
					calls += "C"
					if i != 1 || r.Method != "GET" || r.Body != nil || r.URL.Path != "/"+c.id+"/flow/3" {
						t.Error("wrong next cursor")
					}
					return movedResponse(i, suffix), nil
				})[:2]}
				u.Paths = movePaths(t, false, func(i int, r *http.Request) (*http.Response, error) {
					if i > 1 || r.Method != "GET" || r.Body != nil || r.URL.Path != "/"+c.id+"/flow/3" {
						t.Error("wrong cursor")
					}
					calls += string(rune('0' + i))
					if len(calls) == 1 && tc.mode == "already tried" {
						return nil, net.ErrClosed
					}
					if len(calls) == 1 || tc.mode == "already tried" && len(calls) == 2 {
						return movedResponse(i, partial), nil
					}
					if len(calls) == 2 {
						switch tc.mode {
						case "same carrier recovers":
							return movedResponse(i, suffix), nil
						case "slow retry":
							time.Sleep(8 * time.Second)
							return movedResponse(i, suffix), nil
						case "partial twice":
							return movedResponse(i, partial), nil
						case "denied":
							res := movedResponse(i, "")
							res.StatusCode = 403
							return res, nil
						case "short budget":
							time.Sleep(11 * time.Second)
						}
						return nil, syscall.ECONNRESET
					}
					if tc.mode == "already tried" {
						return nil, net.ErrClosed
					}
					res := movedResponse(i, suffix)
					switch tc.mode {
					case "next uplink", "stale reply", "new denial":
						cur = next
						close(retired)
						if tc.mode == "next uplink" {
							return nil, net.ErrClosed
						}
						if tc.mode == "new denial" {
							res.StatusCode = 403
						}
						if tc.mode == "stale reply" {
							res = movedResponse(i, "\x00\x00\x00\x03xxx\xff\xff\xff\xff")
						}
					case "idle then data":
						res = movedResponse(i, "\x00\x00\x00\x00"+suffix)
					case "clean end":
						res = movedResponse(i, "\xff\xff\xff\xff")
					case "oversized":
						res = movedResponse(i, "\x00\x00\x80\x01")
					case "truncated":
						res = movedResponse(i, partial)
					case "heartbeats":
						res = movedResponse(i, strings.Repeat("\x00", 16))
					case "peer denied":
						res.StatusCode = 403
					case "wrong protocol":
						res.ProtoMajor = 3
					case "cancel":
						cancel()
					case "silent headers":
						<-r.Context().Done()
						return nil, r.Context().Err()
					case "silent body", "short budget":
						res.Body = io.NopCloser(&heldFrame{r.Context(), time.Minute, strings.NewReader(suffix)})
					}
					return res, nil
				})[:2]
				old := movePaths(t, false, func(i int, r *http.Request) (*http.Response, error) {
					if cur != nil {
						t.Error("used retired transport")
						return nil, net.ErrClosed
					}
					cur = u
					return movedResponse(i, "\x00\x00\x00\x03abc"+partial), nil
				})
				c = NewClient([2]Path(old[:2]), 12*time.Second)
				c.Stall, c.PreferH2, c.HedgeFrames = 4*time.Second, true, true
				c.target = "192.0.2.91:443"
				c.streaming.Store(true)
				c.FollowUplink(func() *Uplink { return cur }, nil)
				c.ready[0].Store(true)
				c.negotiated[0].Store(true)
				c.ready[1].Store(tc.mode != "unproven")
				c.negotiated[1].Store(tc.mode != "legacy" && tc.mode != "unproven")
				if tc.mode == "disabled" {
					c.disable(1)
				}
				if tc.mode == "other address" {
					u.Paths[1].Address = "192.0.2.3:443"
				}
				out := new(memory)
				start := time.Now()
				err := c.downloadFlow(ctx, out)
				want := "abc"
				if tc.ok && tc.mode != "clean end" {
					want += "def"
				}
				if (err == nil) != tc.ok || out.dst.String() != want || calls != tc.calls || time.Since(start) != time.Duration(tc.seconds)*time.Second {
					t.Fatalf("calls=%q received=%q elapsed=%v err=%v", calls, out.dst.String(), time.Since(start), err)
				}
				if (strings.Contains(tc.mode, "deni") || tc.mode == "wrong protocol" || tc.mode == "oversized") && !errors.Is(err, errRejected) {
					t.Error("lost rejection")
				}
			})
		})
	}
}
