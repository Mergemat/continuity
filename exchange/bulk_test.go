package exchange

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestBulkHistory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := new(PathHistory)
		client := func() *Client {
			c := NewDualClient([2]Path{}, [2]Path{}, time.Second)
			c.History = h
			for i := range 4 {
				c.negotiated[i].Store(true)
				c.rememberStart(i)
			}
			return c
		}
		record := func(path int, wait time.Duration, windows int) {
			c := client()
			c.active.Store(int32(path))
			p := pace{}
			for range 1 + 3*windows {
				time.Sleep(wait)
				p.observe(pageSize, wait, 0)
			}
			c.samples[path] = p.sample()
			c.rememberSuccess()
		}
		check := func(path int, want time.Duration) {
			t.Helper()
			c := client()
			start := time.Now()
			c.headStart(t.Context(), path)
			if elapsed := time.Since(start); elapsed != want {
				t.Fatalf("path %d waited %v, want %v", path, elapsed, want)
			}
		}
		record(0, 300*time.Millisecond, 1)
		check(0, 0)
		record(0, 300*time.Millisecond, 2)
		check(2, 0)
		c := client()
		c.lost[1].Store(true)
		c.headStart(t.Context(), 0)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		c.lost[1].Store(false)
		c.headStart(ctx, 0)
		if c.BulkHeadStarts() != 0 || !h.bulk[0].tryPeer {
			t.Fatal("unavailable peer or canceled session consumed the hint")
		}
		if i, ok := client().StartPath(); !ok || i != 1 {
			t.Fatalf("warm path %d %t", i, ok)
		}
		check(0, 120*time.Millisecond)
		check(0, 0) // One exploration without a comparison.
		record(1, 250*time.Millisecond, 2)
		check(0, 0) // Near tie.
		record(1, 90*time.Millisecond, 2)
		record(0, 0, 0) // Short session cannot erase a bulk sample.
		check(0, 120*time.Millisecond)
		check(1, 0)
		if i, ok := client().StartPath(); !ok || i != 1 {
			t.Fatal("ignored measured advantage", i, ok)
		}
		time.Sleep(30 * time.Second)
		check(0, 0)
		record(1, 75*time.Millisecond, 2)
		record(0, 150*time.Millisecond, 2)
		check(0, 0) // Both fast.
	})
}

// The faster handshake has slower data. Exercise the whole client,
// including verified stream termination and the final DELETE response.
func TestBulkChoice(t *testing.T) {
	for _, badClose := range []bool{false, true} {
		t.Run(map[bool]string{true: "failed close", false: "success"}[badClose], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := &PathHistory{last: 1}
				for n := range 3 {
					var paths [2]Path
					for i := range paths {
						paths[i] = Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
							res := &http.Response{StatusCode: 204, ProtoMajor: 3 - i, TLS: testState(), Header: make(http.Header), Body: http.NoBody}
							switch r.Method {
							case "HEAD":
								select {
								case <-r.Context().Done():
									return nil, r.Context().Err()
								case <-time.After([]time.Duration{10 * time.Millisecond, 50 * time.Millisecond}[i]):
								}
								res.StatusCode = 200
								res.Header.Set(flowHeader, flowVersion)
								res.Header.Set(startHeader, startVersion)
							case "GET":
								var body bytes.Buffer
								for range 7 {
									binary.Write(&body, binary.BigEndian, uint32(pageSize))
									body.Write(make([]byte, pageSize))
								}
								binary.Write(&body, binary.BigEndian, endFrame)
								res.Header.Set(flowHeader, flowVersion)
								res.StatusCode = 200
								res.Body = io.NopCloser(&body)
								if i == 0 {
									res.Body = io.NopCloser(pacedBody{&body})
								}
							case "DELETE":
								if badClose && n == 0 {
									res.StatusCode = 403
								}
							}
							return res, nil
						})}
					}
					c := NewClient(paths, 3*time.Second)
					c.History = h
					ep := &memory{src: bytes.NewReader(nil)}
					start := time.Now()
					err := c.Run(t.Context(), ep)
					elapsed := time.Since(start)
					synctest.Wait()
					if ep.dst.Len() != 7*pageSize {
						t.Fatal("incorrect delivery")
					}
					if badClose && n == 0 {
						if err == nil || h.last != 1 || !h.bulk[0].at.IsZero() {
							t.Fatal("failed session changed history")
						}
						continue
					}
					slow := n == 0 || badClose && n == 1
					t.Logf("run=%d active=%d elapsed=%v", n, c.Active(), elapsed)
					if err != nil || (c.Active() == 0) != slow || slow != (elapsed > 2*time.Second) {
						t.Fatal("wrong choice", err)
					}
				}
			})
		})
	}
}

type delayedPages struct {
	ctx context.Context
	io.Reader
	wait time.Duration
}

func (d delayedPages) Read(p []byte) (int, error) {
	if len(p) > 4 {
		select {
		case <-d.ctx.Done():
			return 0, d.ctx.Err()
		case <-time.After(d.wait):
		}
	}
	return d.Reader.Read(p)
}

func TestBulkRecovery(t *testing.T) {
	for _, tc := range []struct {
		name           string
		primary, other time.Duration
		count, wins    uint64
	}{
		{"faster reserve", 900 * time.Millisecond, 100 * time.Millisecond, 1, 1},
		{"slower reserve", 900 * time.Millisecond, 800 * time.Millisecond, 1, 0},
		{"healthy", 200 * time.Millisecond, 100 * time.Millisecond, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const pages = 17
				payload := make([]byte, pageSize*pages)
				for i := range payload {
					payload[i] = byte(i % 251)
				}
				var paths [2]Path
				for i := range paths {
					paths[i] = Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						res := &http.Response{StatusCode: 204, ProtoMajor: 3 - i, TLS: testState(), Header: make(http.Header), Body: http.NoBody}
						if r.Method == "POST" {
							return res, nil
						}
						begin := 0
						if i == 1 {
							begin = 7 * pageSize
						}
						if r.Method != "GET" || !strings.HasSuffix(r.URL.Path, "/flow"+partKey(uint64(begin))) {
							t.Error("unexpected cursor", i)
							return nil, io.ErrUnexpectedEOF
						}
						var data bytes.Buffer
						for j := begin; j < len(payload); j += pageSize {
							binary.Write(&data, binary.BigEndian, uint32(pageSize))
							data.Write(payload[j : j+pageSize])
						}
						binary.Write(&data, binary.BigEndian, endFrame)
						res.StatusCode = 200
						res.Header.Set(flowHeader, flowVersion)
						res.Body = io.NopCloser(delayedPages{r.Context(), &data, []time.Duration{tc.primary, tc.other}[i]})
						return res, nil
					})}
				}
				c := NewClient(paths, 12*time.Second)
				c.Stall = 4 * time.Second
				c.History = new(PathHistory)
				c.HedgeFrames = true
				c.TraceDownload = true
				c.streaming.Store(true)
				for i := range paths {
					c.ready[i].Store(true)
					c.negotiated[i].Store(true)
				}
				ep := new(memory)
				start := time.Now()
				err := c.downloadFlow(t.Context(), ep)
				synctest.Wait()
				attempts, wins, wait, _ := c.FrameHedges()
				t.Log("elapsed", time.Since(start), "overlaps", attempts, "wins", wins)
				if tc.wins > 0 && (!c.samples[0].slow || c.samples[1].at.IsZero() || c.samples[1].slow) {
					t.Fatal("missing measurements across recovery")
				}
				if err != nil || !bytes.Equal(ep.dst.Bytes(), payload) || attempts != tc.count || c.BulkHedges() != tc.count || wins != tc.wins || c.Stalls() != 0 || c.Active() != int(tc.wins) || wait != int64(tc.wins)*500 {
					t.Fatal("unexpected recovery", err, attempts, wins, wait, c.BulkHedges())
				}
			})
		})
	}
}
