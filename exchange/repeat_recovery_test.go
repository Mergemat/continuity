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

type returningSocket struct {
	roundTrip
	selected atomic.Int32
}

func (r *returningSocket) UseRecoveryConn() { r.selected.Add(1) }

// A recovery socket can carry an authorized GET but cannot add one.
// Refusing it must leave the ordinary return to HTTP/2 available.
func TestReturnToStalledHTTP2(t *testing.T) {
	for _, mode := range []string{"qualified", "short-h2", "short-h3", "eof-h2", "eof-h3", "unmanaged", "manual", "retired", "different-address", "finished"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
				defer cancel()
				a, b := 1024, 1024
				if mode == "short-h2" {
					a--
				}
				if mode == "short-h3" {
					b--
				}
				selectCount := int32(0)
				if mode == "qualified" {
					selectCount = 1
				}
				var calls atomic.Int32
				h2 := new(returningSocket)
				dispatch := func(i int) roundTrip {
					return func(req *http.Request) (*http.Response, error) {
						head := make(http.Header)
						head.Set(flowHeader, flowVersion)
						response := func(body io.Reader) (*http.Response, error) {
							return &http.Response{Header: head, StatusCode: 200, TLS: testState(), ProtoMajor: 3 - i, Body: io.NopCloser(body)}, nil
						}
						n := int(calls.Add(1))
						if req.Method != "GET" || n > 3 || i != n%2 {
							t.Error("unexpected request", n, req.Method, i)
							return nil, errRejected
						}
						pos := [...]int{0, 0, a, a + b}[n]
						if !strings.HasSuffix(req.URL.Path, "/flow/"+strconv.Itoa(pos)) {
							t.Errorf("cursor %d at request %d", pos, n)
							return nil, errRejected
						}
						if n < 3 && h2.selected.Load() != 0 || n == 3 && h2.selected.Load() != selectCount {
							t.Error("unexpected recovery socket selection", n)
						}
						size := [...]int{0, a, b, 8192}[n]
						var body bytes.Buffer
						body.Write(binary.BigEndian.AppendUint32(nil, uint32(size)))
						body.Write(bytes.Repeat([]byte{byte(n)}, size))
						if n == 3 || n == 2 && mode == "finished" {
							body.Write(binary.BigEndian.AppendUint32(nil, endFrame))
							return response(&body)
						}
						if n == 1 && mode == "eof-h2" || n == 2 && mode == "eof-h3" {
							return response(&body)
						}
						return response(io.MultiReader(&body, &heldFrame{req.Context(), time.Minute, bytes.NewReader(nil)}))
					}
				}
				h2.roundTrip = dispatch(1)
				paths := [2]Path{{Address: "example.invalid", Transport: dispatch(0)}, {Address: "example.invalid", Transport: h2}}
				if mode == "different-address" {
					paths[0].Address = "other.invalid"
				}
				c := NewClient(paths, 12*time.Second)
				c.Stall = 4 * time.Second
				c.History = new(PathHistory)
				c.HedgeFrames = true
				c.PreferH2 = mode != "unmanaged"
				c.streaming.Store(true)
				c.active.Store(1)
				if mode == "manual" {
					c.SlowDownloadKbps = 1
				}
				if mode == "retired" {
					done := make(chan struct{})
					close(done)
					c.retired = done
				}
				for i := range paths {
					c.ready[i].Store(true)
					c.negotiated[i].Store(true)
				}
				ep := new(memory)
				err := c.downloadFlow(ctx, ep)
				want := append(bytes.Repeat([]byte{1}, a), bytes.Repeat([]byte{2}, b)...)
				gets := 3
				if mode == "finished" {
					gets = 2
				} else {
					want = append(want, bytes.Repeat([]byte{3}, 8192)...)
				}
				if err != nil || !bytes.Equal(ep.dst.Bytes(), want) || int(calls.Load()) != gets || h2.selected.Load() != selectCount {
					t.Fatalf("err=%v delivered=%d/%d requests=%d/%d recovery=%d/%d", err, ep.dst.Len(), len(want), calls.Load(), gets, h2.selected.Load(), selectCount)
				}
			})
		})
	}
}
