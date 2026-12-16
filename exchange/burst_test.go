package exchange

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Each case delivers a real prefix, then stops between complete frames.
// A successful reserve must own exactly the suffix at the committed cursor.
func TestManagedHeartbeat(t *testing.T) {
	for _, tc := range []struct {
		name         string
		probes, wins int32
	}{
		{"QUIC first", 1, 1}, {"HTTP2 first", 1, 1}, {"repeated loss", 1, 1},
		{"idle", 0, 0}, {"one window", 0, 0}, {"one fast window", 0, 0}, {"uploading", 0, 0},
		{"legacy", 0, 0}, {"other address", 0, 0}, {"manual speed", 0, 0}, {"disabled", 0, 0},
		{"old path wins", 1, 0}, {"wrong protocol", 1, 0}, {"heartbeat only", 1, 0}, {"bad TLS", 1, 0},
		{"canceled", 1, 0}, {"alternate lost", 1, 0}, {"late heartbeat", 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				begin := time.Now()
				h2 := new(recoveryH2Path)
				c := newRecoveryH2Client(h2)
				c.TraceDownload = true
				if tc.name == "QUIC first" {
					c.active.Store(0)
				}
				primary := c.Active()
				c.ready[0].Store(true)
				c.negotiated[0].Store(tc.name != "legacy")
				switch tc.name {
				case "other address":
					c.paths[0].Address = "other.invalid"
				case "uploading":
					c.History.uploads.used = 2 * uploadFloor
				case "manual speed":
					c.SlowDownloadKbps = 10
				case "disabled":
					c.HedgeFrames = false
				}
				n := 7
				if tc.name == "one window" {
					n = 4
				}
				payload := bytes.Repeat([]byte{'b'}, pageSize)
				prefix := bytes.Repeat(payload, n)
				tail := []byte("finish")
				next := bytes.Repeat([]byte{'c'}, 4096)
				var probes, returns, closed atomic.Int32
				path := func(cursor int) string { return "/" + c.id + "/flow/" + strconv.Itoa(cursor) }
				operation := func(i int) roundTrip {
					return func(r *http.Request) (*http.Response, error) {
						if r.Method != http.MethodGet {
							t.Error("unexpected operation", r.Method)
							return nil, io.ErrClosedPipe
						}
						hdr := make(http.Header)
						hdr.Set(flowHeader, flowVersion)
						res := &http.Response{StatusCode: 200, TLS: testState(), ProtoMajor: 3 - i, Header: hdr}
						hold := func(d time.Duration, b []byte) io.Reader { return &heldFrame{r.Context(), d, bytes.NewReader(b)} }
						var body io.Reader
						switch {
						case i == primary && r.URL.Path == path(0):
							var reads []io.Reader
							for j := range n {
								pause := 20 * time.Millisecond
								if tc.name == "one fast window" && j <= 3 {
									pause = 100 * time.Millisecond
								}
								reads = append(reads, hold(pause, trialFrames(payload, false)))
							}
							if tc.name == "idle" || tc.name == "late heartbeat" {
								delay := 2 * time.Second
								if tc.name == "late heartbeat" {
									delay = 2500 * time.Millisecond
								}
								reads = append(reads, hold(delay, make([]byte, 4)))
							}
							reads = append(reads, hold(3500*time.Millisecond, trialFrames(tail, true)))
							body = io.MultiReader(reads...)
						case i != primary:
							if probes.Add(1) != 1 || r.URL.Path != path(len(prefix)) || r.Host != "localhost" || r.Header.Get("Cache-Control") != "no-store" {
								t.Error("invalid recovery request", i, r.URL.Path)
							}
							if elapsed := time.Since(begin) - time.Duration(n)*20*time.Millisecond; elapsed != 2250*time.Millisecond {
								t.Error("dispatch after last delivery", elapsed)
							}
							context.AfterFunc(r.Context(), func() { closed.Add(1) })
							body = hold(100*time.Millisecond, trialFrames(tail, true))
							switch tc.name {
							case "old path wins", "late heartbeat":
								body = hold(2*time.Second, trialFrames(tail, true))
							case "heartbeat only":
								body = bytes.NewReader(make([]byte, 4))
							case "wrong protocol":
								res.ProtoMajor = 3 - primary
							case "bad TLS":
								res.TLS = nil
							case "alternate lost":
								c.disable(i)
							case "canceled":
								time.AfterFunc(50*time.Millisecond, cancel)
							case "repeated loss":
								body = io.MultiReader(hold(100*time.Millisecond, trialFrames(next, false)), hold(15*time.Second, nil))
							}
						default:
							if returns.Add(1) != 1 || tc.name != "repeated loss" || r.URL.Path != path(len(prefix)+len(next)) || !h2.selected.Load() {
								t.Error("unexpected return", i, r.URL.Path, h2.selected.Load())
							}
							body = bytes.NewReader(trialFrames(tail, true))
						}
						res.Body = io.NopCloser(body)
						return res, nil
					}
				}
				h2.roundTrip = operation(1)
				c.paths[0].Transport = operation(0)
				dst := new(memory)
				err := c.downloadFlow(ctx, dst)
				synctest.Wait()
				expected := prefix
				if tc.name == "repeated loss" {
					expected = append(expected, next...)
					if returns.Load() != 1 {
						t.Error("wrong number of returns", returns.Load())
					}
				} else if h2.selected.Load() {
					t.Error("unnecessary recovery socket")
				}
				if tc.name == "canceled" {
					if err != context.Canceled {
						t.Error("lost cancellation", err)
					}
				} else {
					if err != nil {
						t.Error(err)
					}
					expected = append(expected, tail...)
				}
				if !bytes.Equal(dst.dst.Bytes(), expected) || c.received.Load() != uint64(len(expected)) {
					t.Error("incorrect reassembly", dst.dst.Len(), len(expected))
				}
				if probes.Load() != tc.probes || closed.Load() != tc.probes || c.hedgeWins.Load() != uint64(tc.wins) {
					t.Error("requests, releases, wins", probes.Load(), closed.Load(), c.hedgeWins.Load())
				}
				if tc.wins > 0 && c.hedgeWait.Load() != 2250 {
					t.Error("wrong delay", c.hedgeWait.Load())
				}
			})
		})
	}
}

// The queued HTTP/2 GET owns its original retry. Crossing four seconds
// must neither queue a second GET behind it nor abandon a viable QUIC path.
func TestPendingTCPReserve(t *testing.T) {
	for _, tc := range []struct {
		name            string
		done            time.Duration
		win, finalRetry bool
	}{
		{"slow reserve", 5200 * time.Millisecond, true, false},
		{"concurrent receipt", 5200 * time.Millisecond, true, false},
		{"long body", 16 * time.Second, true, false},
		{"foreground fragment", 5600 * time.Millisecond, false, false},
		{"foreground heartbeat", 5600 * time.Millisecond, false, false},
		{"both silent", 14250 * time.Millisecond, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				h2 := new(recoveryH2Path)
				c := newRecoveryH2Client(h2)
				c.active.Store(0)
				c.ready[0].Store(true)
				c.negotiated[0].Store(true)
				head := bytes.Repeat([]byte("x"), 7*pageSize)
				end := trialFrames([]byte("ok"), true)
				cursor := "/" + c.id + "/flow/" + strconv.Itoa(len(head))
				var gets [2]atomic.Int32
				stream := func(i int) roundTrip {
					return func(r *http.Request) (*http.Response, error) {
						hdr := make(http.Header)
						hdr.Set(flowHeader, flowVersion)
						res := &http.Response{StatusCode: 200, ProtoMajor: 3 - i, Header: hdr, TLS: testState()}
						hold := func(d time.Duration, data []byte) io.Reader { return &heldFrame{r.Context(), d, bytes.NewReader(data)} }
						call := gets[i].Add(1)
						var body io.Reader
						if call == 1 && i == 0 {
							var chunks []io.Reader
							for off := 0; off < len(head); off += pageSize {
								chunks = append(chunks, hold(20*time.Millisecond, trialFrames(head[off:off+pageSize], false)))
							}
							switch tc.name {
							case "foreground fragment":
								chunks = append(chunks, hold(5*time.Second, end[:1]), hold(600*time.Millisecond, end[1:]))
							case "foreground heartbeat":
								chunks = append(chunks, hold(5*time.Second, make([]byte, 4)), hold(600*time.Millisecond, end))
							default:
								chunks = append(chunks, hold(30*time.Second, nil))
							}
							body = io.MultiReader(chunks...)
						} else {
							if r.Method != http.MethodGet || r.URL.Path != cursor {
								t.Error("unexpected cursor", r.Method, r.URL.Path)
								return nil, io.ErrClosedPipe
							}
							switch {
							case i == 0 && call == 2 && tc.finalRetry:
								body = bytes.NewReader(end)
							case i == 1 && call == 1:
								switch tc.name {
								case "long body":
									body = io.MultiReader(hold(10750*time.Millisecond, trialFrames([]byte("o"), false)), hold(3*time.Second, trialFrames([]byte("k"), true)))
								case "slow reserve", "concurrent receipt":
									if tc.name == "concurrent receipt" {
										time.AfterFunc(2100*time.Millisecond, func() { c.active.Store(1) })
									}
									body = hold(2950*time.Millisecond, end)
								default:
									body = hold(30*time.Second, nil)
								}
							default:
								t.Error("duplicate GET", i, call)
								return nil, io.ErrClosedPipe
							}
						}
						res.Body = io.NopCloser(body)
						return res, nil
					}
				}
				c.paths[0].Transport = stream(0)
				h2.roundTrip = stream(1)
				dst := new(memory)
				err := c.downloadFlow(t.Context(), dst)
				synctest.Wait()
				if err != nil || !bytes.Equal(dst.dst.Bytes(), append(head, 'o', 'k')) {
					t.Fatal("transfer", err, dst.dst.Len())
				}
				if elapsed := time.Since(start) - 140*time.Millisecond; elapsed != tc.done {
					t.Error("completion after prefix", elapsed)
				}
				if gets[1].Load() != 1 || (gets[0].Load() == 2) != tc.finalRetry || (c.hedgeWins.Load() == 1) != tc.win {
					t.Error("GETs and wins", gets[0].Load(), gets[1].Load(), c.hedgeWins.Load())
				}
			})
		})
	}
}

// A reserve that already ended is no longer pending while the transport
// releases its response. The ordinary GET still owns its full timeout.
func TestSlowReserveClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h2 := new(recoveryH2Path)
		c := newRecoveryH2Client(h2)
		c.active.Store(0)
		c.ready[0].Store(true)
		c.negotiated[0].Store(true)
		head := bytes.Repeat([]byte{'r'}, 7*pageSize)
		response := func(proto int, body io.ReadCloser) *http.Response {
			hdr := make(http.Header)
			hdr.Set(flowHeader, flowVersion)
			return &http.Response{StatusCode: 200, ProtoMajor: proto, TLS: testState(), Header: hdr, Body: body}
		}
		var q, tcp atomic.Int32
		start := time.Now()
		c.paths[0].Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			if q.Add(1) != 1 {
				t.Error("unexpected return to QUIC")
				return nil, io.ErrClosedPipe
			}
			var parts []io.Reader
			for i := 0; i < len(head); i += pageSize {
				frame := trialFrames(head[i:i+pageSize], false)
				parts = append(parts, &heldFrame{r.Context(), 20 * time.Millisecond, bytes.NewReader(frame)})
			}
			parts = append(parts, &heldFrame{r.Context(), 30 * time.Second, bytes.NewReader(nil)})
			return response(3, io.NopCloser(io.MultiReader(parts...))), nil
		})
		h2.roundTrip = func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/"+c.id+"/flow/"+strconv.Itoa(len(head)) {
				t.Error("wrong cursor")
			}
			switch tcp.Add(1) {
			case 1:
				return response(2, delayedReturnClose{bytes.NewReader([]byte{0, 0, 0, 0})}), nil
			case 2:
				if elapsed := time.Since(start) - 140*time.Millisecond; elapsed != 4*time.Second {
					t.Error("retry at", elapsed)
				}
				return response(2, io.NopCloser(bytes.NewReader(trialFrames([]byte("ok"), true)))), nil
			}
			t.Error("too many requests")
			return nil, io.ErrClosedPipe
		}
		dst := new(memory)
		err := c.downloadFlow(t.Context(), dst)
		time.Sleep(16 * time.Second)
		if err != nil || !bytes.Equal(dst.dst.Bytes(), append(head, 'o', 'k')) || tcp.Load() != 2 {
			t.Error(err, dst.dst.Len(), tcp.Load())
		}
	})
}
