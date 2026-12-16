package exchange

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// Read already returned EOF. Closing the response must not turn that error
// into evidence for a second stream timeout.
type delayedReturnClose struct{ io.Reader }

func (delayedReturnClose) Close() error { time.Sleep(13 * time.Second); return nil }

func TestReturnBoundaries(t *testing.T) {
	for _, kind := range []string{"slow close", "first frame", "later frame", "renewal", "cancel", "uplink"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
				defer cancel()
				start := time.Now()
				prefix := bytes.Repeat([]byte{'a'}, 1024)
				ep := new(memory)
				var c *Client
				var next *Uplink
				var calls []int
				var paths [2]Path
				for i := range paths {
					paths[i] = Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						if r.Method != "GET" || r.Body != nil || r.Header.Get("Exchange-Target") != "" || r.URL.Path != "/"+c.id+"/flow"+partKey(uint64(ep.dst.Len())) {
							t.Fatalf("unexpected %s %s at %d", r.Method, r.URL.Path, ep.dst.Len())
						}
						calls = append(calls, i)
						res := &http.Response{TLS: lateTLS(), ProtoMajor: 3 - i, Header: http.Header{flowHeader: {flowVersion}}, StatusCode: 200}
						delay := func(d time.Duration, b []byte) io.Reader { return &heldFrame{r.Context(), d, bytes.NewReader(b)} }
						switch len(calls) {
						case 1:
							res.Body = io.NopCloser(io.MultiReader(bytes.NewReader(trialFrames(prefix, false)), delay(time.Minute, nil)))
						case 2:
							if kind == "slow close" {
								res.Body = delayedReturnClose{bytes.NewReader(nil)}
								return res, nil
							}
							<-r.Context().Done()
							switch kind {
							case "cancel":
								cancel()
							case "uplink":
								next = &Uplink{Paths: paths[:], Preferred: 1}
							}
							return nil, r.Context().Err()
						case 3:
							var body []io.Reader
							switch kind {
							case "first frame", "later frame":
								// Retiring H2 cannot turn either absolute frame deadline into a
								// sliding timeout. Keep the body active with one page in 32s.
								c.disable(1)
								if kind == "later frame" {
									body = append(body, bytes.NewReader(trialFrames([]byte("!"), false)))
								}
								page := trialFrames(bytes.Repeat([]byte{'b'}, pageSize), true)
								body = append(body, bytes.NewReader(page[:2048]))
								for j := 2048; j < len(page); j += 2048 {
									body = append(body, delay(2*time.Second, page[j:min(j+2048, len(page))]))
								}
							case "renewal":
								// A legitimate idle lease rotates at 30s without committing more data.
								for range 14 {
									body = append(body, delay(2*time.Second, make([]byte, 4)))
								}
								body = append(body, delay(2*time.Second, binary.BigEndian.AppendUint32(nil, rotateFrame)))
							case "uplink":
								body = append(body, bytes.NewReader(trialFrames([]byte("!"), true)))
							default:
								return nil, io.ErrUnexpectedEOF
							}
							res.Body = io.NopCloser(io.MultiReader(body...))
						default:
							return nil, io.ErrUnexpectedEOF
						}
						return res, nil
					})}
				}
				c = NewClient(paths, 12*time.Second)
				c.PreferH2, c.HedgeFrames, c.History, c.Stall = true, true, new(PathHistory), 4*time.Second
				c.streaming.Store(true)
				c.target = "origin"
				c.FollowUplink(func() *Uplink { return next }, nil)
				for i := range paths {
					c.ready[i].Store(true)
					c.negotiated[i].Store(true)
				}
				err := c.downloadFlow(ctx, ep)
				elapsed := time.Since(start)
				want := prefix
				gets := []int{0, 1}
				switch kind {
				case "slow close":
					if !errors.Is(err, io.EOF) {
						t.Error("expected EOF", err)
					}
				case "first frame":
					gets = []int{0, 1, 0}
					if err == nil || elapsed != 28*time.Second || c.ReplayTimeouts() != 1 {
						t.Errorf("want 12s replay limit after two timeouts, got %v replayTimeouts=%d err=%v", elapsed, c.ReplayTimeouts(), err)
					}
				case "later frame":
					want = append(want, '!')
					// A new byte permits the ordinary retry at the new cursor.
					gets = []int{0, 1, 0, 0}
					if err == nil || elapsed != 24*time.Second || c.FrameTimeouts() != 1 {
						t.Errorf("want 8s frame limit after two timeouts, got %v frameTimeouts=%d err=%v", elapsed, c.FrameTimeouts(), err)
					}
				case "renewal":
					gets = []int{0, 1, 0, 0}
					if !errors.Is(err, io.ErrUnexpectedEOF) {
						t.Errorf("expected renewed GET failure, got %v", err)
					}
				case "cancel":
					if err != context.Canceled || c.SamePathRetries() != 0 {
						t.Errorf("expected parent cancellation, got %v", err)
					}
				case "uplink":
					want = append(want, '!')
					gets = []int{0, 1, 1}
					if err != nil || next == nil || c.attached.Load() != next || c.SamePathRetries() != 0 {
						t.Errorf("expected fresh H2 handoff, got %v", err)
					}
				}
				if !slices.Equal(calls, gets) || !bytes.Equal(ep.dst.Bytes(), want) {
					t.Errorf("GETs %v want %v, delivered %d want %d", calls, gets, ep.dst.Len(), len(want))
				}
			})
		})
	}
}
