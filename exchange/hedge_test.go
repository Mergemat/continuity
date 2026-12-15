package exchange

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type heldFrame struct {
	ctx   context.Context
	delay time.Duration
	io.Reader
}

func (r *heldFrame) Read(p []byte) (int, error) {
	if r.delay != 0 {
		select {
		case <-r.ctx.Done():
			return 0, r.ctx.Err()
		case <-time.After(r.delay):
			r.delay = 0
		}
	}
	return r.Reader.Read(p)
}

func TestFrameRace(t *testing.T) {
	for _, kind := range []string{"reserve", "primary", "legacy", "invalid TLS", "rejected", "heartbeat", "oversize", "truncated", "both stalled", "abort", "disabled", "second frame", "buffered primary", "simultaneous", "no prefix", "unconfirmed", "delayed header"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				const prefix = "\x00\x00\x00\x03abc"
				const rest = "\x00\x00\x00\x03def\x00\x00\x00\x03ghi\xff\xff\xff\xff"
				var gets atomic.Int32
				var closed atomic.Int32
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if kind == "abort" {
					time.AfterFunc(2500*time.Millisecond, cancel)
				}
				var paths [2]Path
				for i := range paths {
					paths[i] = Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						h := make(http.Header)
						h.Set(flowHeader, flowVersion)
						res := &http.Response{TLS: testState(), ProtoMajor: 3 - i, Header: h, StatusCode: 200}
						if i == 0 {
							d := 3 * time.Second
							if kind == "reserve" || kind == "both stalled" || kind == "abort" {
								d = 30 * time.Second
							}
							body := io.MultiReader(strings.NewReader(prefix+rest[:5]), &heldFrame{r.Context(), d, strings.NewReader(rest[5:])})
							if kind == "second frame" {
								body = io.MultiReader(strings.NewReader(prefix+rest[:5]), &heldFrame{r.Context(), d, strings.NewReader(rest[5:12])}, &heldFrame{r.Context(), d, strings.NewReader(rest[12:])})
							}
							switch kind {
							case "buffered primary":
								// Some transports return buffered payload even after cancellation.
								body = io.MultiReader(strings.NewReader(prefix+rest[:5]), &heldFrame{context.WithoutCancel(r.Context()), d, strings.NewReader(rest[5:])})
							case "no prefix":
								body = io.MultiReader(strings.NewReader(prefix[:2]), &heldFrame{r.Context(), d, strings.NewReader(prefix[2:] + rest)})
							case "delayed header":
								body = io.MultiReader(strings.NewReader(prefix+rest[:1]), &heldFrame{r.Context(), d, strings.NewReader(rest[1:])})
							}
							res.Body = io.NopCloser(body)
							return res, nil
						}
						if r.Method != "GET" || !strings.HasSuffix(r.URL.Path, "/flow/3") {
							t.Error("wrong resume request")
						}
						n := gets.Add(1)
						context.AfterFunc(r.Context(), func() { closed.Add(1) })
						data := rest
						delay := 350 * time.Millisecond
						if n == 1 {
							switch kind {
							case "simultaneous":
								delay = time.Second
							case "invalid TLS":
								res.TLS = nil
							case "rejected":
								res.StatusCode = 403
							case "heartbeat":
								data = "\x00\x00\x00\x00" + rest
							case "oversize":
								data = "\x00\x01\x00\x00"
							case "truncated":
								data = rest[:6]
							case "primary", "abort", "both stalled", "second frame":
								delay = 30 * time.Second
							}
						}
						res.Body = io.NopCloser(&heldFrame{r.Context(), delay, strings.NewReader(data)})
						return res, nil
					})}
				}
				c := NewClient(paths, 12*time.Second)
				c.Stall = 4 * time.Second
				c.TraceDownload = true
				c.HedgeFrames = kind != "disabled"
				c.streaming.Store(true)
				for i := range paths {
					c.ready[i].Store(i == 0 || kind != "unconfirmed")
					c.negotiated[i].Store(i == 0 || kind != "legacy")
				}
				ep := new(memory)
				err := c.downloadFlow(ctx, ep)
				synctest.Wait()
				elapsed := time.Since(start)
				attempts, wins, wait, read := c.FrameHedges()
				_, retries := c.Counts()
				t.Log(elapsed, attempts, wins, wait, read, gets.Load(), closed.Load(), retries)
				if closed.Load() != gets.Load() {
					t.Fatal("orphaned request")
				}
				if kind == "abort" {
					if err != context.Canceled || ep.dst.String() != "abc" || wins != 0 || attempts != 1 {
						t.Fatal("canceled race", err)
					}
					return
				}
				if err != nil || !bytes.Equal(ep.dst.Bytes(), []byte("abcdefghi")) {
					t.Fatal("incorrect delivery", err, ep.dst.String())
				}
				switch kind {
				case "buffered primary":
					if elapsed != 3*time.Second || attempts != 1 || wins != 1 || retries != 0 || c.Active() != 1 {
						t.Fatal("late primary superseded winner")
					}
				case "simultaneous":
					if elapsed != 3*time.Second || attempts != 1 || wins > 1 || retries != 0 || c.Active() != int(wins) {
						t.Fatal("inconsistent winner")
					}
				case "reserve", "delayed header":
					if elapsed != 2350*time.Millisecond || wins != 1 || attempts != 1 || wait != 2000 || read != 350 || c.Active() != 1 || retries != 0 || c.Stalls() != 0 || gets.Load() != 1 {
						t.Fatal("missed early recovery")
					}
				case "both stalled":
					if elapsed != 4350*time.Millisecond || wins != 0 || attempts != 1 || c.Active() != 1 || retries != 1 || c.FrameTimeouts() != 1 || gets.Load() != 2 {
						t.Fatal("ordinary fallback lost")
					}
				default:
					n := int32(1)
					if kind == "legacy" || kind == "disabled" || kind == "no prefix" || kind == "unconfirmed" {
						n = 0
					}
					duration := 3 * time.Second
					if kind == "second frame" {
						duration *= 2
					}
					if elapsed != duration || wins != 0 || attempts != uint64(n) || gets.Load() != n || c.Active() != 0 || retries != 0 || c.Stalls() != 0 {
						t.Fatal("premature switch")
					}
				}
			})
		})
	}
}
