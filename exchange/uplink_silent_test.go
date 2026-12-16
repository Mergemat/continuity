package exchange

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestUplinkSilentHeaders(t *testing.T) {
	for _, tc := range []struct {
		name           string
		calls, seconds int
		ok             bool
	}{
		{"H2", 2, 4, true}, {"H3", 2, 4, true}, {"healthy", 1, 3, true},
		{"both silent", 2, 12, false}, {"denied", 1, 4, false}, {"unproven", 2, 8, true},
		{"unproven H3", 2, 8, true}, {"unproven slow", 1, 7, true},
		{"unproven denial", 2, 8, false}, {"unproven silent", 2, 12, false},
		{"unproven canceled", 1, 8, false},
		{"wrong address", 1, 12, false}, {"legacy", 1, 12, false}, {"disabled", 1, 12, false},
		{"short remaining window", 1, 7, false}, {"timeout only", 1, 12, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				path := 3
				if tc.name == "H3" || tc.name == "unproven H3" {
					path = 2
				}
				u := &Uplink{Preferred: path ^ 2}
				calls := 0
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				u.Paths = movePaths(t, true, func(i int, r *http.Request) (*http.Response, error) {
					calls++
					if i != path^(calls-1) || r.Method != http.MethodGet || r.Body != nil {
						t.Error("unexpected attempt")
					}
					if tc.name == "healthy" {
						time.Sleep(3 * time.Second)
						return movedResponse(i, ""), nil
					}
					if tc.name == "unproven slow" {
						time.Sleep(7 * time.Second)
						return movedResponse(i, ""), nil
					}
					if i != path && tc.name == "unproven denial" {
						res := movedResponse(i, "")
						res.StatusCode = 403
						return res, nil
					}
					if i == path || tc.name == "both silent" || tc.name == "unproven silent" {
						<-r.Context().Done()
						if tc.name == "unproven canceled" {
							cancel()
						}
						if tc.name == "denied" {
							res := movedResponse(i, "")
							res.StatusCode = 403
							return res, nil
						}
						return nil, r.Context().Err()
					}
					return movedResponse(i, ""), nil
				})
				c := moveClient(movePaths(t, false, func(int, *http.Request) (*http.Response, error) { panic("retired transport") }), func() *Uplink { return u })
				proven := !strings.HasPrefix(tc.name, "unproven")
				c.ready[path^1].Store(proven)
				c.negotiated[path^1].Store(proven && tc.name != "legacy")
				limit := c.timeout
				switch tc.name {
				case "wrong address":
					u.Paths[u.Preferred^1].Address = "127.0.0.1:444"
				case "disabled":
					c.disable(path ^ 1)
				case "short remaining window":
					limit = 7 * time.Second
				case "timeout only":
					c.Stall = 0
				}
				began := time.Now()
				first, err := c.resumeUplink(ctx, u, path, began.Add(limit))
				if first != nil {
					first.cancel()
					first.response.Body.Close()
				}
				if calls != tc.calls || (err == nil) != tc.ok || time.Since(began) != time.Duration(tc.seconds)*time.Second {
					t.Fatalf("calls=%d elapsed=%v err=%v", calls, time.Since(began), err)
				}
			})
		})
	}
}
