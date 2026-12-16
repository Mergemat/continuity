package exchange

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestTimedOutComparisonReceipt(t *testing.T) {
	for _, tc := range []struct {
		name        string
		posts, gets int
	}{
		{"retry", 2, 1}, {"second timeout", 2, 0}, {"denied", 1, 0},
		{"unauthenticated", 1, 0}, {"lost transport", 1, 0}, {"GET spent", 1, 1},
		{"pool busy", 1, 0}, {"parent stopped", 1, 0}, {"peer lost", 1, 0},
		{"partial hedge", 1, 0}, {"long first window", 1, 0},
		{"different primary", 1, 0}, {"late success", 1, 0}, {"peer penalized", 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				parent, cancel := context.WithCancel(t.Context())
				defer cancel()
				const first = 5 * paceWindow
				const second = first + 2*paceWindow
				var posts, gets int
				var began time.Time
				peer := roundTrip(func(req *http.Request) (*http.Response, error) {
					res := &http.Response{TLS: testState(), ProtoMajor: 2, StatusCode: 204, Body: http.NoBody}
					switch req.Method {
					case http.MethodPost:
						posts++
						cursor := first
						if posts == 1 {
							began = time.Now()
						} else {
							if time.Since(began) < 4*time.Second {
								t.Error("pool budget bypassed")
							}
							cursor = second
						}
						if req.ContentLength != 0 || !strings.HasSuffix(req.URL.Path, "/flow/"+strconv.Itoa(cursor)) {
							t.Errorf("unexpected receipt %v", req.URL)
						}
						if posts == 1 || tc.name == "second timeout" {
							switch tc.name {
							case "denied":
								res.StatusCode = 403
							case "unauthenticated":
								res.TLS = nil
							case "lost transport":
								return nil, io.ErrUnexpectedEOF
							case "late success":
								<-req.Context().Done()
							case "GET spent":
							default:
								<-req.Context().Done()
								return nil, req.Context().Err()
							}
						}
					case http.MethodGet:
						gets++
						res.StatusCode = 403
					default:
						t.Errorf("unexpected method %s", req.Method)
					}
					return res, nil
				})
				c := NewClient([2]Path{{Address: "localhost"}, {Address: "localhost", Transport: peer}}, 12*time.Second)
				c.History = new(PathHistory)
				c.ready[1].Store(true)
				c.negotiated[1].Store(true)
				c.canPreview[1].Store(true)
				c.received.Store(first)
				w := &watchdog{client: c, race: &frameRace{parent: parent, minCursor: 1}, last: time.Now()}
				start := 550 * time.Millisecond
				if tc.name == "long first window" {
					start = time.Second
				}
				w.compareThroughput(start)
				synctest.Wait()
				// Keep this cursor monotonic through admission and later retry.
				c.received.Store(second - 1)
				w.compareThroughput(time.Second)
				time.Sleep(3 * time.Second)
				w.compareThroughput(time.Second)
				time.Sleep(time.Second)
				w.compareThroughput(time.Second)
				c.received.Store(second)
				w.compareThroughput(time.Second - time.Nanosecond)
				switch tc.name {
				case "pool busy":
					c.History.nextTrial = time.Now().Add(time.Minute)
				case "parent stopped":
					cancel()
				case "peer lost":
					c.ready[1].Store(false)
				case "peer penalized":
					c.History.until[1] = time.Now().Add(time.Minute)
				case "different primary":
					c.active.Store(1)
				case "partial hedge":
					c.frameHedges.Add(1)
				}
				w.compareThroughput(time.Second)
				time.Sleep(5 * time.Second)
				c.received.Add(2 * paceWindow)
				w.compareThroughput(2 * time.Second)
				time.Sleep(time.Second)
				synctest.Wait()
				if n, wins := c.SpeedChecks(); n != uint64(tc.posts) || wins != 0 || posts != tc.posts || gets != tc.gets {
					t.Fatalf("receipts %d GETs %d checks %d wins %d", posts, gets, n, wins)
				}
			})
		})
	}
}
