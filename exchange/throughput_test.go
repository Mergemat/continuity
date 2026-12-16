package exchange

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type flowReader struct {
	*bytes.Reader
	ctx       context.Context
	delay     time.Duration
	closed    *atomic.Int32
	recoverAt int
}

func (r *flowReader) Read(dst []byte) (int, error) {
	if r.recoverAt > 0 && r.Len() < r.recoverAt {
		r.delay = 20 * time.Millisecond
	}
	if len(dst) > 4 && r.delay > 0 {
		select {
		case <-time.After(r.delay):
		case <-r.ctx.Done():
			return 0, r.ctx.Err()
		}
	}
	return r.Reader.Read(dst)
}
func (r *flowReader) Close() error { r.closed.Add(1); return nil }

func TestBulkComparison(t *testing.T) {
	for _, name := range []string{"faster", "larger offset", "slower", "late", "heartbeat", "truncated", "denied", "fast enough", "busy pool", "unsupported", "manual", "non-managed", "wrong identity", "duplicate cursor version", "wrong trial protocol", "single slow window", "foreground ends",
		"busy downlink", "ignored cancellation", "denied receipt", "wrong receipt identity", "cursor moved", "recovered foreground"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const step = pageSize / 2
				data := make([]byte, 55*step+197)
				if name == "single slow window" {
					data = data[:10*step]
				}
				if name == "foreground ends" {
					data = data[:13*step+9]
				}
				for i := range data {
					data[i] = byte((i*i + 3*i + 1) % 251)
				}
				var gets, closed, checks atomic.Int32
				var paths [2]Path
				for i := range paths {
					paths[i] = Path{Address: "localhost", Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
						res := &http.Response{StatusCode: 204, Header: make(http.Header), TLS: testState(), ProtoMajor: 3 - i, Body: http.NoBody}
						if req.Method == "POST" {
							if i == 1 && gets.Load() == 1 {
								if checks.Add(1) != 1 || req.ContentLength != 0 || req.Header.Get(previewHeader) != "" ||
									!strings.HasSuffix(req.URL.Path, "/flow/"+strconv.Itoa(13*step)) {
									t.Errorf("unexpected peer receipt %v, size %d", req.URL, req.ContentLength)
								}
								switch name {
								case "busy downlink":
									start := time.Now()
									<-req.Context().Done()
									if time.Since(start) != 555*time.Millisecond {
										t.Errorf("receipt timeout %v", time.Since(start))
									}
									return nil, req.Context().Err()
								case "ignored cancellation":
									time.Sleep(650 * time.Millisecond)
								case "denied receipt":
									res.StatusCode = 403
								case "wrong receipt identity":
									res.TLS = nil
								case "cursor moved":
									time.Sleep(410 * time.Millisecond)
								case "recovered foreground":
									time.Sleep(500 * time.Millisecond)
								}
							}
							return res, nil
						}
						if got := exact(req.Header, previewHeader, "1"); got != (i == 1) {
							t.Errorf("preview GET on path %d = %t", i, got)
						}
						gets.Add(1)
						_, cursor, _ := strings.Cut(req.URL.Path, "/flow/")
						pos, err := strconv.Atoi(cursor)
						want := 13 * step
						if name == "cursor moved" {
							want += 2 * step
						}
						if err != nil || (i == 0 && pos != 0) || (i == 1 && pos != want) {
							t.Errorf("unexpected cursor %d on path %d", pos, i)
							return nil, io.ErrUnexpectedEOF
						}
						res.Header.Set(flowHeader, flowVersion)
						res.StatusCode = 200
						var payload []byte
						delay := 185 * time.Millisecond
						size := step
						if name == "fast enough" {
							delay = 100 * time.Millisecond
						}
						if i == 1 {
							size = 21119 // The two routes use different frame boundaries.
							delay = 0
							switch name {
							case "denied":
								res.StatusCode = 403
							case "wrong identity":
								res.TLS = nil
							case "duplicate cursor version":
								res.Header.Add(flowHeader, "other")
							case "wrong trial protocol":
								res.ProtoMajor = 3
							case "late", "foreground ends":
								delay = 450 * time.Millisecond
							case "slower":
								time.Sleep(1025 * time.Millisecond)
							case "larger offset":
								time.Sleep(680 * time.Millisecond)
							default:
								time.Sleep(370 * time.Millisecond)
							}
						}
						for off := pos; off < len(data); {
							n := min(len(data)-off, size)
							payload = binary.BigEndian.AppendUint32(payload, uint32(n))
							payload = append(payload, data[off:off+n]...)
							off += n
						}
						payload = binary.BigEndian.AppendUint32(payload, endFrame)
						if i == 1 && name == "truncated" {
							payload = payload[:paceWindow-503]
						}
						if i == 1 && name == "heartbeat" {
							payload = binary.BigEndian.AppendUint32(nil, 0)
						}
						r := &flowReader{Reader: bytes.NewReader(payload), ctx: req.Context(), delay: delay, closed: &closed}
						if name == "recovered foreground" && i == 0 {
							r.recoverAt = len(payload) - 13*(step+4)
						}
						res.Body = r
						return res, nil
					})}
				}
				c := NewClient(paths, 12*time.Second)
				c.Stall = 4 * time.Second
				c.History = new(PathHistory)
				c.PreferH2 = name != "non-managed"
				c.HedgeFrames = true
				c.TraceDownload = true
				if name == "busy pool" {
					c.History.nextTrial = time.Now().Add(time.Minute)
				}
				if name == "manual" {
					c.SlowDownloadKbps = 10
				}
				for i := range paths {
					c.ready[i].Store(true)
					c.negotiated[i].Store(i == 0 || name != "unsupported")
				}
				ep := new(memory)
				started := time.Now()
				err := c.downloadFlow(t.Context(), ep)
				synctest.Wait()
				elapsed := time.Since(started)
				if err != nil || !bytes.Equal(data, ep.dst.Bytes()) || c.received.Load() != uint64(len(data)) {
					t.Fatalf("corrupt download after %v: len=%d cursor=%d, err=%v", elapsed, ep.dst.Len(), c.received.Load(), err)
				}
				attempts, wins, _, _ := c.FrameHedges()
				want := uint64(1)
				switch name {
				case "fast enough", "unsupported", "single slow window", "busy pool", "manual", "non-managed":
					want = 0
				}
				if n, _ := c.SpeedChecks(); n != want || checks.Load() != int32(want) {
					t.Fatalf("comparison count = %d, receipts = %d, want %d", n, checks.Load(), want)
				}
				switch name {
				case "busy downlink", "ignored cancellation", "denied receipt", "wrong receipt identity", "recovered foreground":
					want = 0
				}
				if attempts != want || c.BulkHedges() != want || gets.Load() != int32(want+1) || closed.Load() != gets.Load() || c.stalls.Load() != 0 || c.retries.Load() != 0 {
					t.Fatalf("attempts=%d wanted=%d gets=%d closed=%d stalls=%d retries=%d", attempts, want, gets.Load(), closed.Load(), c.stalls.Load(), c.retries.Load())
				}
				if name == "faster" || name == "larger offset" || name == "cursor moved" {
					if wins != 1 || c.Active() != 1 || elapsed >= 4*time.Second {
						t.Fatalf("wins=%d active=%d duration=%v", wins, c.Active(), elapsed)
					}
				} else if wins != 0 || c.Active() != 0 {
					t.Fatalf("replaced current stream, wins=%d active=%d", wins, c.Active())
				}
			})
		})
	}
}

func TestTrialPayloadLimits(t *testing.T) {
	for _, header := range []uint32{0, pageSize + 1, endFrame, rotateFrame} {
		if trialPayload(bytes.NewReader(binary.BigEndian.AppendUint32(nil, header)), true) != nil {
			t.Fatalf("accepted header %d", header)
		}
	}
	b := bytes.Repeat([]byte{0, 0, 0, 1, 'X'}, paceWindow)
	r := bytes.NewReader(b)
	if trialPayload(r, true) != nil || len(b)-r.Len() != 24*5 {
		t.Fatal("unbounded short-frame trial")
	}
}
