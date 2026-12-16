package exchange

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

type replayClose struct {
	io.Reader
	onClose func()
}

func (r replayClose) Close() error {
	r.onClose()
	return nil
}

// After an HTTP/2 stall and a partial HTTP/3 replay, the client can use
// the one return GET on the original HTTP/2 transport. Never repeat a
// local write or start the target again, even for a partial replay.
func TestReturnToOriginalH2AfterPartialReplay(t *testing.T) {
	for _, kind := range []string{"resume", "silent", "header only", "stuck", "rejected", "canceled", "disabled", "eof", "tiny", "manual", "retired", "other address", "uplink"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
				defer cancel()
				start := time.Now()
				prefix := bytes.Repeat([]byte{'a'}, 1024)
				if kind == "tiny" {
					prefix = prefix[:1023]
				}
				suffix := bytes.Repeat([]byte{'b'}, 4096)
				var paths [2]Path
				var c *Client
				var next *Uplink
				ep := new(memory)
				var gets []int
				for i := range paths {
					paths[i] = Path{Address: "example.invalid", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						if r.Method != "GET" || r.Body != nil || r.Header.Get("Exchange-Target") != "" || r.URL.Path != "/"+c.id+"/flow"+partKey(uint64(ep.dst.Len())) {
							t.Fatalf("unexpected %s %s after %d bytes", r.Method, r.URL.Path, ep.dst.Len())
						}
						gets = append(gets, i)
						res := &http.Response{TLS: lateTLS(), ProtoMajor: 3 - i, Header: http.Header{flowHeader: {flowVersion}}, StatusCode: 200}
						hold := func() io.Reader { return &heldFrame{r.Context(), time.Minute, bytes.NewReader(nil)} }
						switch len(gets) {
						case 1:
							res.Body = io.NopCloser(io.MultiReader(bytes.NewReader(trialFrames(prefix, false)), hold()))
						case 2:
							switch kind {
							case "rejected":
								return nil, errRejected
							case "eof":
								res.Body = delayedReturnClose{bytes.NewReader(trialFrames(suffix, true)[:1024])}
							case "silent":
								<-r.Context().Done()
								return nil, r.Context().Err()
							case "header only":
								res.Body = io.NopCloser(io.MultiReader(bytes.NewReader(trialFrames(suffix, true)[:4]), hold()))
							default:
								partial := io.MultiReader(bytes.NewReader(trialFrames(suffix, true)[:1024]), hold())
								res.Body = replayClose{partial, func() {
									switch kind {
									case "canceled":
										cancel()
									case "disabled":
										c.disable(1)
									case "retired":
										done := make(chan struct{})
										close(done)
										c.retired = done
									case "uplink":
										next = &Uplink{Paths: paths[:], Preferred: 0}
									}
								}}
							}
						case 3:
							if kind == "stuck" {
								res.Body = io.NopCloser(hold())
							} else {
								res.Body = io.NopCloser(bytes.NewReader(trialFrames(suffix, true)))
							}
						default:
							t.Fatal("extra request", gets)
						}
						return res, nil
					})}
				}
				h2 := &returningSocket{roundTrip: paths[1].Transport.(roundTrip)}
				paths[1].Transport = h2
				if kind == "other address" {
					paths[0].Address = "other.invalid"
				}
				c = NewClient(paths, 12*time.Second)
				c.PreferH2, c.HedgeFrames, c.History, c.Stall = true, true, new(PathHistory), 4*time.Second
				c.streaming.Store(true)
				c.active.Store(1)
				c.target = "origin"
				c.FollowUplink(func() *Uplink { return next }, nil)
				if kind == "manual" {
					c.SlowDownloadKbps = 1
				}
				for i := range paths {
					c.ready[i].Store(true)
					c.negotiated[i].Store(true)
				}
				err := c.downloadFlow(ctx, ep)
				elapsed := time.Since(start)
				want := prefix
				wantGets := []int{1, 0}
				switch kind {
				case "resume", "uplink":
					want = append(prefix, suffix...)
					wantGets = append(wantGets, 1)
					if kind == "uplink" {
						wantGets[2] = 0
					}
					if err != nil || elapsed != 16*time.Second || kind == "resume" && c.ReplayTimeouts() != 1 {
						t.Errorf("err=%v elapsed=%s replay=%d", err, elapsed, c.ReplayTimeouts())
					}
				case "stuck":
					wantGets = append(wantGets, 1)
					if err == nil || elapsed != 28*time.Second || c.SamePathRetries() != 1 {
						t.Errorf("err=%v elapsed=%s", err, elapsed)
					}
				default:
					if err == nil || kind == "rejected" && !errors.Is(err, errRejected) || kind == "canceled" && !errors.Is(err, context.Canceled) {
						t.Errorf("err=%v", err)
					}
				}
				if !slices.Equal(gets, wantGets) || !bytes.Equal(ep.dst.Bytes(), want) || h2.selected.Load() != 0 {
					t.Errorf("GETs=%v want=%v bytes=%d want=%d recovery connections=%d", gets, wantGets, ep.dst.Len(), len(want), h2.selected.Load())
				}
			})
		})
	}
}
