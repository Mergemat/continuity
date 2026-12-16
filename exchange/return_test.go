package exchange

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// A silent QUIC stream can leave a live target with useful bytes already
// committed. A completely congested HTTP/2 pool can then miss even the full
// retry deadline. Only that pair of events allows one return to QUIC.
func TestReturnToDeliveringPath(t *testing.T) {
	for _, kind := range []string{"resume", "renew", "trickle", "silent", "rejected", "canceled", "disconnect", "manual", "tiny", "small", "no prefix", "lost route", "new cursor"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
				defer cancel()
				prefix := bytes.Repeat([]byte{0x2b}, pageSize)
				if kind == "tiny" {
					prefix = prefix[:1023]
				}
				if kind == "small" {
					prefix = prefix[:1024]
				}
				if kind == "no prefix" {
					prefix = nil
				}
				suffix := bytes.Repeat([]byte{0x34}, 8192)
				frame := func(b []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) }
				end := binary.BigEndian.AppendUint32(nil, endFrame)
				response := func(i int, reader io.Reader) (*http.Response, error) {
					h := make(http.Header)
					h.Set(flowHeader, flowVersion)
					return &http.Response{TLS: testState(), StatusCode: 200, ProtoMajor: 3 - i, Header: h, Body: io.NopCloser(reader)}, nil
				}
				var c *Client
				var initial, resumed, spare atomic.Int32
				var paths [2]Path
				for i := range paths {
					paths[i] = Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						_, raw, ok := strings.Cut(r.URL.Path, "/flow/")
						pos, e := strconv.Atoi(raw)
						if !ok || e != nil || r.Method != "GET" {
							t.Error("unexpected request")
							return nil, errRejected
						}
						if initial.CompareAndSwap(0, 1) {
							if pos != 0 || i != 0 {
								t.Error("bad initial path or offset")
							}
							return response(i, io.MultiReader(bytes.NewReader(frame(prefix)), &heldFrame{r.Context(), time.Minute, bytes.NewReader(nil)}))
						}
						if i == 1 {
							n := spare.Add(1)
							if n == 1 {
								if pos != len(prefix) {
									t.Error("backup cursor", pos)
								}
								switch kind {
								case "rejected":
									res, _ := response(i, http.NoBody)
									res.StatusCode = http.StatusForbidden
									return res, nil
								case "canceled":
									cancel()
								case "disconnect":
									return nil, io.ErrUnexpectedEOF
								case "lost route":
									c.lost[0].Store(true)
								case "new cursor":
									return response(i, bytes.NewReader(append(frame(suffix), end...)))
								}
							}
							<-r.Context().Done()
							return nil, r.Context().Err()
						}
						n := resumed.Add(1)
						if pos != len(prefix) {
							t.Error("restored cursor", pos)
						}
						if n == 1 && kind == "renew" {
							return response(i, bytes.NewReader(binary.BigEndian.AppendUint32(nil, rotateFrame)))
						}
						if kind == "silent" || n > 2 {
							<-r.Context().Done()
							return nil, r.Context().Err()
						}
						// Start with one whole frame so the normal four-second early
						// watchdog applies to all subsequent reads. A delayed but active
						// second frame must not be cut off just because it took six seconds.
						body := append(frame(suffix), end...)
						parts := []io.Reader{bytes.NewReader(append(frame([]byte("!")), body[:2048]...))}
						count := 3
						if kind == "trickle" {
							count = 5
						}
						for j := 0; j < count; j++ {
							lo, hi := 2048+j*1024, 2048+(j+1)*1024
							if j+1 == count {
								hi = len(body)
							}
							parts = append(parts, &heldFrame{r.Context(), 2 * time.Second, bytes.NewReader(body[lo:hi])})
						}
						return response(i, io.MultiReader(parts...))
					})}
				}
				c = NewClient(paths, 12*time.Second)
				c.Stall = 4 * time.Second
				c.History = new(PathHistory)
				c.HedgeFrames = true
				c.PreferH2 = true
				if kind == "manual" {
					c.SlowDownloadKbps = 4
				}
				c.streaming.Store(true)
				for i := range paths {
					c.ready[i].Store(true)
					c.negotiated[i].Store(true)
				}
				ep := new(memory)
				err := c.downloadFlow(ctx, ep)
				elapsed := time.Since(start)
				want := prefix
				wantResume := int32(0)
				switch kind {
				case "resume", "renew", "small":
					want = append(append(prefix, '!'), suffix...)
					wantResume = 1
					if kind == "renew" {
						wantResume++
					}
					if err != nil || elapsed != 22*time.Second || c.SamePathRetries() != 1 || c.Active() != 0 {
						t.Errorf("return failed: err=%v duration=%s retries=%d", err, elapsed, c.SamePathRetries())
					}
				case "new cursor":
					want = append(prefix, suffix...)
					if err != nil || c.Active() != 1 {
						t.Error("working backup was not retained", err)
					}
				case "trickle":
					wantResume = 1
					want = append(prefix, '!')
					if err == nil || elapsed > 36*time.Second || c.FrameTimeouts() == 0 {
						t.Error("missed absolute bound", err, elapsed)
					}
				case "silent":
					wantResume = 1
					if err == nil || elapsed != 28*time.Second || c.SamePathRetries() != 1 {
						t.Error("unbounded outage", err, elapsed)
					}
				default:
					if err == nil || kind == "rejected" && !errors.Is(err, errRejected) || kind == "canceled" && !errors.Is(err, context.Canceled) {
						t.Error("unexpected result", err)
					}
				}
				if !bytes.Equal(ep.dst.Bytes(), want) || resumed.Load() != wantResume || spare.Load() < 1 {
					t.Fatalf("delivered=%d want=%d fallback GETs=%d want=%d backup GETs=%d time=%s err=%v", ep.dst.Len(), len(want), resumed.Load(), wantResume, spare.Load(), elapsed, err)
				}
			})
		})
	}
}
