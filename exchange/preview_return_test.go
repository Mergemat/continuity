package exchange

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestShiftedReturn(t *testing.T) {
	const staged = 3 * pageSize
	const cursor = staged + 2*paceWindow
	for _, tt := range []struct {
		name                    string
		switches, gets, retries uint64
	}{
		{"verified return", 1, 1, 0},
		{"receipt already moved", 1, 1, 0},
		{"return failed", 1, 2, 1},
		{"return stalled", 1, 2, 1},
		{"return truncated", 1, 2, 1},
		{"denied return", 1, 1, 0},
		{"single poor window", 0, 0, 0},
		{"no peer", 0, 0, 0},
		{"unshifted", 0, 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				payload := make([]byte, 19*pageSize)
				for j := range payload {
					payload[j] = byte(j % 251)
				}
				frame := func(data []byte) []byte {
					return append(binary.BigEndian.AppendUint32(nil, uint32(len(data))), data...)
				}
				end := binary.BigEndian.AppendUint32(nil, endFrame)
				response := func(i int, body io.Reader) *http.Response {
					res := &http.Response{StatusCode: 200, Header: make(http.Header), ProtoMajor: 3 - i, TLS: testState(), Body: io.NopCloser(body)}
					res.Header.Set(flowHeader, flowVersion)
					return res
				}
				var c *Client
				var gets atomic.Uint64
				var paths [2]Path
				for i := range paths {
					paths[i] = Path{Address: "192.0.2.8:443", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						if r.Method == http.MethodPost {
							res := response(i, http.NoBody)
							res.StatusCode = 204
							if tt.name == "receipt already moved" {
								c.active.Store(0)
							}
							return res, nil
						}
						n := gets.Add(1)
						if n > 2 || r.Method != "GET" || i != int(n)-1 || !strings.HasSuffix(r.URL.Path, "/flow"+partKey(cursor)) {
							t.Errorf("unexpected request path=%d method=%s n=%d", i, r.Method, n)
							return nil, io.ErrUnexpectedEOF
						}
						if i == 0 {
							switch tt.name {
							case "return failed":
								return nil, io.ErrUnexpectedEOF
							case "return stalled":
								<-r.Context().Done()
								return nil, r.Context().Err()
							case "return truncated":
								return response(i, bytes.NewReader(frame(payload[cursor : cursor+pageSize])[:7])), nil
							case "denied return":
								res := response(i, http.NoBody)
								res.StatusCode = 403
								return res, nil
							}
						}
						return response(i, bytes.NewReader(trialFrames(payload[cursor:], true))), nil
					})}
				}
				c = NewClient(paths, 12*time.Second)
				c.History = new(PathHistory)
				c.Stall = 4 * time.Second
				c.PreferH2 = true
				c.timings.speedChecks.Store(1)
				c.timings.speedWins.Store(1)
				c.active.Store(1)
				c.streaming.Store(true)
				for i := range paths {
					c.ready[i].Store(true)
					c.negotiated[i].Store(true)
				}
				if tt.name == "no peer" {
					c.ready[0].Store(false)
				}
				// The preview already delivered three staged pages in memory. Measure
				// only subsequent real reads. Each full 96KiB window takes 960ms.
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var source []io.Reader
				for j := 0; j < len(payload); j += pageSize {
					delay := 320 * time.Millisecond
					if j < staged || tt.name == "single poor window" && j >= staged+paceWindow {
						delay = 0
					}
					source = append(source, &heldFrame{ctx, delay, bytes.NewReader(frame(payload[j : j+pageSize]))})
				}
				source = append(source, bytes.NewReader(end))
				c.first = &firstStream{path: 1, response: response(1, io.MultiReader(source...)), cancel: cancel, staged: staged, trialRTT: 230 * time.Millisecond, rollbackAfter: 900 * time.Millisecond}
				if tt.name == "unshifted" {
					c.first.rollbackAfter = 0
				}
				ep := new(memory)
				err := c.downloadFlow(t.Context(), ep)
				synctest.Wait()
				if tt.name == "denied return" {
					if !errors.Is(err, errRejected) || !bytes.Equal(ep.dst.Bytes(), payload[:cursor]) {
						t.Fatalf("invalid rejection result %v", err)
					}
				} else if err != nil || !bytes.Equal(ep.dst.Bytes(), payload) || c.received.Load() != uint64(len(payload)) {
					t.Fatalf("err=%v received=%d", err, c.received.Load())
				}
				if c.SlowSwitches() != tt.switches || gets.Load() != tt.gets || c.retries.Load() != tt.retries || !c.History.until[1].IsZero() {
					t.Fatalf("returns=%d GETs=%d retries=%d", c.SlowSwitches(), gets.Load(), c.retries.Load())
				}
			})
		})
	}
}
