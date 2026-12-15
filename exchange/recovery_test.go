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

// One TCP flow makes progress, loses its current path and repeats.
// Every GET must start exactly at the last delivered byte, even when
// a replacement was opened speculatively.
func TestRepeatedRecovery(t *testing.T) {
	for _, kind := range []string{"partial", "silent", "hedged", "unproven", "stuck replay", "slow replay"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const faults = 12
				var paths [2]Path
				var gets atomic.Int32
				for i := range paths {
					paths[i] = Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						n := int(gets.Add(1)) - 1
						if i != n%2 || n > faults || r.Method != "GET" || !strings.HasSuffix(r.URL.Path, "/flow/"+strconv.Itoa(n)) {
							t.Error("incorrect request", n, i)
							return nil, io.ErrUnexpectedEOF
						}
						var data bytes.Buffer
						if n == 0 || kind != "unproven" && kind != "stuck replay" && kind != "slow replay" {
							binary.Write(&data, binary.BigEndian, uint32(1))
							data.WriteByte(byte(n))
						}
						var tail io.Reader
						switch {
						case n > 0 && kind == "slow replay":
							binary.Write(&data, binary.BigEndian, uint32(1))
							tail = &heldFrame{r.Context(), 10 * time.Second, bytes.NewReader([]byte{1, 255, 255, 255, 255})}
						case n == faults:
							binary.Write(&data, binary.BigEndian, endFrame)
							tail = bytes.NewReader(nil)
						case kind == "silent" || kind == "unproven":
							if n > 0 && kind == "unproven" {
								binary.Write(&data, binary.BigEndian, uint32(0))
							}
							tail = &heldFrame{r.Context(), time.Minute, bytes.NewReader(nil)}
						default:
							binary.Write(&data, binary.BigEndian, uint32(512))
							payload := make([]byte, 512)
							for j := range payload {
								payload[j] = byte(n + j + 1)
							}
							tail = trickle{r.Context(), bytes.NewReader(payload)}
						}
						h := make(http.Header)
						h.Set(flowHeader, flowVersion)
						return &http.Response{StatusCode: 200, Header: h, TLS: testState(), ProtoMajor: 3 - i, Body: io.NopCloser(io.MultiReader(&data, tail))}, nil
					})}
				}
				c := NewClient(paths, 12*time.Second)
				c.Stall = 4 * time.Second
				c.streaming.Store(true)
				c.HedgeFrames = kind == "hedged"
				for i := range paths {
					c.ready[i].Store(true)
					c.negotiated[i].Store(true)
				}
				ep := new(memory)
				ctx, cancel := context.WithTimeout(t.Context(), 160*time.Second)
				defer cancel()
				start := time.Now()
				err := c.downloadFlow(ctx, ep)
				elapsed := time.Since(start)
				_, retries := c.Counts()
				extra, wins, _, _ := c.FrameHedges()
				t.Logf("elapsed=%v delivered=%d gets=%d stalls=%d retries=%d extra=%d wins=%d", elapsed, ep.dst.Len(), gets.Load(), c.Stalls(), retries, extra, wins)
				if (c.ReplayTimeouts() != 0) != (kind == "stuck replay") || c.ReplayTimeouts() > 1 {
					t.Fatal("wrong replay timeout count", c.ReplayTimeouts())
				}
				if kind == "slow replay" {
					if err != nil || elapsed != 14*time.Second || gets.Load() != 2 || !bytes.Equal(ep.dst.Bytes(), []byte{0, 1}) {
						t.Fatal("cut a slow but working retry", err)
					}
					return
				}
				if kind == "stuck replay" {
					if err == nil || elapsed != 16*time.Second || gets.Load() != 2 || c.Stalls() != 1 || ep.dst.Len() != 1 {
						t.Fatal("stuck replay exceeded its deadline or retried the same cursor")
					}
					return
				}
				if kind == "unproven" {
					if err == nil || elapsed != 16*time.Second || gets.Load() != 2 || c.Stalls() != 1 || ep.dst.Len() != 1 {
						t.Fatal("heartbeat reset the budget or shortened the retry")
					}
					return
				}
				want := make([]byte, faults+1)
				for i := range want {
					want[i] = byte(i)
				}
				wantElapsed := faults * c.Stall
				if kind == "hedged" {
					wantElapsed -= c.Stall / 2
				}
				if err != nil || elapsed != wantElapsed || gets.Load() != faults+1 || !bytes.Equal(ep.dst.Bytes(), want) || c.Stalls()+wins != faults || retries != c.Stalls() || extra != wins {
					t.Fatal("repeated recovery failed", err)
				}
			})
		})
	}
}
