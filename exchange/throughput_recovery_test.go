package exchange

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestComparisonRecovery(t *testing.T) {
	const twoWindows = 7 * pageSize // Prime, then two windows of three pages each.
	for _, tc := range []struct {
		name        string
		tail        int
		tries, wins uint64
	}{
		{"first window", 288731 - 4*pageSize, 1, 1},
		{"slow start", 12 * pageSize, 1, 1},
		{"coalesced ramp", 12 * pageSize, 1, 1},
		{"late first frame", 12 * pageSize, 1, 1},
		{"unconfirmed overlap", 12 * pageSize, 1, 1},
		{"split flight", 12 * pageSize, 1, 1},
		{"weak flight", 12 * pageSize, 1, 0},
		{"late split", 12 * pageSize, 1, 0},
		{"recovered stream", 12 * pageSize, 1, 0},
		{"slow second window", 12 * pageSize, 1, 0},
		{"shared link", 12 * pageSize, 1, 0},
		{"burst only", 12 * pageSize, 1, 0},
		{"two bursts", 12 * pageSize, 1, 0},
		{"terminal overlap", 288731 - twoWindows, 1, 1},
		{"one page", pageSize, 1, 1},
		{"tiny terminal", pageSize - 1, 1, 0},
		{"late terminal", pageSize, 1, 0},
		{"no end marker", pageSize, 1, 0},
		{"partial progress", 4 * pageSize, 1, 0},
		{"denied then stall", 4 * pageSize, 2, 1},
		{"both denied", 4 * pageSize, 2, 0},
		{"slow after denial", 8 * pageSize, 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				prefix, delay := twoWindows, 375*time.Millisecond
				ramp := tc.name == "slow start" || tc.name == "shared link" || tc.name == "burst only" || tc.name == "two bursts"
				if tc.name == "first window" || ramp {
					prefix, delay = 3*pageSize, 575*time.Millisecond
				}
				// Milliseconds from the cursor GET to HTTP headers and each
				// successive page. Keep partial foreground bytes in the race.
				var times []int
				var progress int
				var pace time.Duration
				switch tc.name {
				case "coalesced ramp":
					prefix, delay = 3*pageSize, 480*time.Millisecond
					times = []int{247, 566, 781, 1158, 1269, 1302, 1457, 1458}
					progress, pace = 116694, 480*time.Millisecond
				case "late first frame", "unconfirmed overlap", "split flight", "weak flight", "recovered stream", "late split":
					delay = 1001*time.Millisecond/3 + 1
					times = []int{264, 935, 986, 1072, 1703, 1703, 1703, 1704}
					progress, pace = 89594, 465*time.Millisecond
					if tc.name == "recovered stream" {
						progress, pace = 4*pageSize+4096, 245*time.Millisecond
					}
				case "slow second window":
					prefix, delay = 3*pageSize, 1240*time.Millisecond/3+1
					times = []int{264, 895, 1156, 1388, 1702, 1928, 2164, 2373}
					progress, pace = 194985, 410*time.Millisecond
				}
				data := make([]byte, prefix+tc.tail)
				for j := range data {
					data[j] = byte(j % 251)
				}
				frame := func(b []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) }
				end := binary.BigEndian.AppendUint32(nil, endFrame)
				var peer, closed atomic.Int32
				var stopped atomic.Int64
				var c *Client
				var paths [2]Path
				for i := range paths {
					paths[i] = Path{Address: "192.0.2.1:8443", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						res := &http.Response{StatusCode: 204, Header: make(http.Header), TLS: testState(), ProtoMajor: 3 - i, Body: http.NoBody}
						if r.Method == "POST" {
							if tc.name == "unconfirmed overlap" && (i == 0 || peer.Load() != 0) {
								// Only the peer's initial receipt can return. No
								// intervening foreground credit has been confirmed.
								<-r.Context().Done()
								return nil, r.Context().Err()
							}
							return res, nil
						}
						res.StatusCode = 200
						res.Header.Set(flowHeader, flowVersion)
						at := time.Now()
						context.AfterFunc(r.Context(), func() {
							closed.Add(1)
							if i == 1 {
								stopped.Store(time.Since(at).Milliseconds())
							}
						})
						var parts []io.Reader
						add := func(delay time.Duration, b []byte) {
							parts = append(parts, &heldFrame{r.Context(), delay, bytes.NewReader(b)})
						}
						cursor := 0
						tail := data[prefix:]
						if i == 0 {
							for j := 0; j < prefix; j += pageSize {
								add(delay, frame(data[j:j+pageSize]))
							}
							if times != nil {
								for range progress / pageSize {
									add(pace, frame(tail[:pageSize]))
									tail = tail[pageSize:]
								}
								part := progress % pageSize
								add(10*time.Millisecond, frame(tail[:pageSize])[:4+part])
								add(840*time.Millisecond, tail[part:pageSize])
								tail = tail[pageSize:]
							}
							if ramp {
								for len(tail) > 0 {
									add(delay, frame(tail[:pageSize]))
									tail = tail[pageSize:]
								}
							}
							switch tc.name {
							case "terminal overlap":
								add(90*time.Millisecond, frame(tail[:pageSize/2]))
								tail = tail[pageSize/2:]
							case "partial progress":
								for range 3 {
									add(40*time.Millisecond, frame(tail[:pageSize/2]))
									tail = tail[pageSize/2:]
								}
								add(40*time.Millisecond, frame(tail[:pageSize])[:pageSize+3])
								add(100*time.Millisecond, tail[pageSize-1:pageSize])
								tail = tail[pageSize:]
							case "slow after denial":
								for range 6 {
									add(900*time.Millisecond, frame(tail[:pageSize]))
									tail = tail[pageSize:]
								}
								add(0, binary.BigEndian.AppendUint32(nil, pageSize))
								add(3*time.Second, tail[:pageSize])
								tail = tail[pageSize:]
							case "denied then stall", "both denied":
								add(200*time.Millisecond, frame(tail[:pageSize]))
								tail = tail[pageSize:]
								for range 2 {
									add(0, binary.BigEndian.AppendUint32(nil, pageSize))
									add(3*time.Second, tail[:pageSize])
									tail = tail[pageSize:]
								}
							}
							add(700*time.Millisecond, nil)
						} else {
							cursor = prefix
							if n := peer.Add(1); n == 2 {
								advance := pageSize
								if tc.name == "slow after denial" {
									advance *= 6
								}
								cursor += advance
								tail = tail[advance:]
							}
							if tc.name == "both denied" || (tc.name == "denied then stall" || tc.name == "slow after denial") && cursor == prefix {
								res.StatusCode = 409
							}
							if times != nil {
								time.Sleep(time.Duration(times[0]) * time.Millisecond)
								for i, at := range times[1:] {
									page := frame(tail[:pageSize])
									start := times[i]
									if i == 0 && (tc.name == "split flight" || tc.name == "weak flight" || tc.name == "late split") {
										n, wait := 12<<10, 8
										if tc.name == "late split" {
											wait = 300
										}
										if tc.name == "weak flight" {
											n = 1 << 10
										}
										add(time.Duration(wait)*time.Millisecond, page[:4+n])
										page = page[4+n:]
										start += wait
									}
									add(time.Duration(at-start)*time.Millisecond, page)
									tail = tail[pageSize:]
								}
							}
							if ramp {
								// A 260ms request followed by slow start. The other
								// stream commits two pages before the first 96 KiB.
								time.Sleep(260 * time.Millisecond)
								for i := 0; len(tail) > 0; i++ {
									delay := 50 * time.Millisecond
									switch i {
									case 0:
										delay = 280 * time.Millisecond
									case 1:
										delay = 260 * time.Millisecond
									case 2:
										delay = 450 * time.Millisecond
									}
									if i == 0 && tc.name == "shared link" || i == 3 && tc.name == "burst only" || i == 6 && tc.name == "two bursts" {
										delay = 3 * time.Second
									}
									add(delay, frame(tail[:pageSize]))
									tail = tail[pageSize:]
								}
							}
							d := 240 * time.Millisecond
							if tc.name == "late terminal" {
								d = 500 * time.Millisecond
							}
							add(d, nil)
						}
						if r.Method != "GET" || r.Host != paths[0].Address || r.URL.Path != "/"+c.id+"/flow"+partKey(uint64(cursor)) || r.Header.Get("Exchange-Target") != "" {
							t.Errorf("unexpected request %s %s", r.Method, r.URL)
						}
						for len(tail) > 0 {
							n := min(len(tail), pageSize)
							add(0, frame(tail[:n]))
							tail = tail[n:]
						}
						if i == 0 || tc.name != "no end marker" {
							add(0, end)
						}
						res.Body = io.NopCloser(io.MultiReader(parts...))
						return res, nil
					})}
				}
				other := Path{Address: "[2001:db8::1]:8443", Transport: roundTrip(func(*http.Request) (*http.Response, error) {
					t.Error("speculation changed addresses")
					return nil, io.ErrUnexpectedEOF
				})}
				c = NewDualClient([2]Path{other, other}, paths, 12*time.Second)
				c.active.Store(2)
				c.target = "example.invalid:443"
				c.Stall = 4 * time.Second
				c.History = new(PathHistory)
				c.HedgeFrames = true
				c.TraceDownload = true
				c.PreferH2 = true
				for i := range c.paths {
					c.ready[i].Store(true)
					c.negotiated[i].Store(true)
				}
				ep := new(memory)
				err := c.downloadFlow(t.Context(), ep)
				synctest.Wait()
				tries, wins, wait, read := c.FrameHedges()
				// In the two-GET cases the comparison failed. A later
				// incomplete-frame recovery may independently succeed.
				if checks, faster := c.SpeedChecks(); checks != 1 || faster > 1 || (faster != 0) != (tc.tries == 1 && tc.wins == 1) {
					t.Errorf("speed checks=%d wins=%d", checks, faster)
				}
				// The incumbent committed two more pages after the GET began.
				if tc.name == "unconfirmed overlap" && c.confirmed.Load() != uint64(prefix) {
					t.Errorf("confirmed %d, want GET cursor %d", c.confirmed.Load(), prefix)
				}
				if wins == 1 && times != nil && read != int64(times[len(times)-1]) {
					t.Errorf("adopted at %dms", read)
				}
				if tc.name == "recovered stream" && stopped.Load() != 1072 {
					t.Errorf("continued after recovery to %dms", stopped.Load())
				}
				if tc.name == "slow after denial" && wait != 500 {
					t.Fatalf("lost early partial hedge, waited %dms", wait)
				}
				if err != nil || !bytes.Equal(data, ep.dst.Bytes()) || c.received.Load() != uint64(len(data)) || tries != tc.tries || wins != tc.wins || c.Active() != 2+int(wins) || closed.Load() != int32(tries)+1 || c.Stalls() != 0 || c.retries.Load() != 0 {
					t.Fatalf("err=%v received=%d tries=%d wins=%d closed=%d stalls=%d", err, c.received.Load(), tries, wins, closed.Load(), c.Stalls())
				}
			})
		})
	}
}
