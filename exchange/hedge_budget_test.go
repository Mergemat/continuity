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

// Most reserves take one second. In asymmetric cases one needs 500 ms
// and the other needs 1500 ms.
// Exercise the same twelve offsets as the packet fixture without relying
// on wall time or one particular network.
func TestHedgeBudget(t *testing.T) {
	for _, tc := range []struct {
		name     string
		step     int
		lose     bool
		wins     int
		fragment int
		seconds  int
	}{
		{"full interval", ackStep, false, 12, 4, 25},
		{"asymmetric", ackStep, false, 12, 4, 20},
		{"lost transport", ackStep, false, 2, 4, 55},
		{"below threshold", ackStep, false, 12, 1023, 25},
		{"substantial fragment", ackStep, false, 12, 1024, 36},
		{"page skew", ackStep - pageSize, false, 12, 4, 25},
		{"sparse", ackStep - pageSize - 1, false, 6, 4, 43},
		{"primary wins second", ackStep, true, 1, 4, 56},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const faults = 12
				lost := tc.name == "lost transport"
				asymmetric := tc.name == "asymmetric" || lost
				var paths [2]Path
				var requests, closed atomic.Int32
				payload := make([]byte, tc.step*(faults+1))
				for i := range payload {
					payload[i] = byte(i % 251)
				}
				for i := range paths {
					paths[i] = Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						if len(r.Header.Values(previewHeader)) != 0 {
							t.Error("ordinary hedge marked as a speed trial")
						}
						h := make(http.Header)
						h.Set(flowHeader, flowVersion)
						res := &http.Response{TLS: testState(), ProtoMajor: 3 - i, Header: h, StatusCode: 200}
						if r.Method == "POST" {
							res.StatusCode = 204
							res.Body = http.NoBody
							return res, nil
						}
						index := int(requests.Add(1)) - 1
						context.AfterFunc(r.Context(), func() { closed.Add(1) })
						// The losing same-transport GET has no effect on the cursor.
						drop := lost && index == 3
						if lost && index > 3 {
							index--
						}
						wantPath := index % 2
						if drop || tc.name == "asymmetric" && index >= 2 {
							wantPath = 0
						}
						if tc.lose && index > 2 {
							wantPath ^= 1
						}
						if index > faults || i != wantPath || !strings.HasSuffix(r.URL.Path, "/flow/"+strconv.Itoa(index*tc.step)) {
							t.Error("bad request", index, i, r.Method)
							return nil, io.ErrUnexpectedEOF
						}
						var data bytes.Buffer
						add := func(part []byte) {
							for len(part) > 0 {
								n := min(pageSize, len(part))
								binary.Write(&data, binary.BigEndian, uint32(n))
								data.Write(part[:n])
								part = part[n:]
							}
						}
						add(payload[index*tc.step : (index+1)*tc.step])
						var tail io.Reader = bytes.NewReader(nil)
						if drop || tc.lose && index == 2 {
							// The watchdog must cancel the losing GET.
							<-r.Context().Done()
							return nil, r.Context().Err()
						}
						if tc.lose && index == 1 {
							// Let the primary finish before the four-second limit.
							// Skip the next request index in the response stream.
							first := bytes.Clone(data.Bytes())
							data.Reset()
							add(payload[2*tc.step : 3*tc.step])
							binary.Write(&data, binary.BigEndian, uint32(pageSize))
							part := bytes.Clone(data.Bytes())
							data.Reset()
							data.Write(first)
							data.Write(part[:5])
							tail = io.MultiReader(&heldFrame{r.Context(), 3 * time.Second, bytes.NewReader(part[5:])}, &heldFrame{r.Context(), time.Minute, bytes.NewReader(nil)})
						} else if index == faults {
							binary.Write(&data, binary.BigEndian, endFrame)
						} else {
							binary.Write(&data, binary.BigEndian, uint32(pageSize))
							data.Write(payload[(index+1)*tc.step : (index+1)*tc.step+tc.fragment-4])
							tail = &heldFrame{r.Context(), time.Minute, bytes.NewReader(nil)}
						}
						delay := time.Second
						if asymmetric {
							delay = []time.Duration{500 * time.Millisecond, 1500 * time.Millisecond}[i]
						}
						if index == 0 {
							delay = 0
						}
						res.Body = io.NopCloser(&heldFrame{r.Context(), delay, io.MultiReader(&data, tail)})
						return res, nil
					})}
				}
				c := NewClient(paths, 12*time.Second)
				c.Stall = 4 * time.Second
				c.HedgeFrames = true
				c.TraceDownload = true
				c.streaming.Store(true)
				for i := range paths {
					c.ready[i].Store(true)
					c.negotiated[i].Store(true)
				}
				start := time.Now()
				ep := new(memory)
				err := c.downloadFlow(t.Context(), ep)
				elapsed := time.Since(start)
				synctest.Wait()
				extra, wins, _, _ := c.FrameHedges()
				_, retries := c.Counts()
				wantExtra := tc.wins
				if tc.lose {
					wantExtra++
				}
				wantRequests := int32(faults + 1)
				wantRetries := faults - wantExtra
				if lost {
					wantRequests++
					wantExtra++
				}
				wantElapsed := time.Duration(tc.seconds) * time.Second
				t.Logf("duration=%v requests=%d closed=%d overlaps=%d wins=%d retries=%d", elapsed, requests.Load(), closed.Load(), extra, wins, retries)
				wantWaits := [4]int64{1000, 1000, 0, 0}
				var same uint64
				if asymmetric {
					wantWaits = [4]int64{500, 1500}
					if !lost {
						same = 10
					}
				}
				if c.SameTransportWins() != same {
					t.Fatalf("same transport wins %d, want %d", c.SameTransportWins(), same)
				}
				if waits := c.ResumeWaits(); waits != wantWaits {
					t.Fatal("wrong resume times", waits)
				}
				if err != nil || !bytes.Equal(ep.dst.Bytes(), payload) || elapsed != wantElapsed || requests.Load() != wantRequests || closed.Load() != requests.Load() || int(extra) != wantExtra || int(wins) != tc.wins || int(retries) != wantRetries {
					t.Fatal("recovery budget or byte stream mismatch", err)
				}
			})
		})
	}
}

func TestResumeHistory(t *testing.T) {
	now := time.Now()
	const deadline = 4 * time.Second
	for i := range 4 {
		var history resumeHistory
		choose := func(want int) {
			t.Helper()
			if got := history.choose(i, now, deadline); got != want {
				t.Fatalf("primary %d, got %d, want %d", i, got, want)
			}
		}
		choose(i ^ 1)
		history[i^1] = resumeSample{now, 2 * time.Second}
		choose(i ^ 1) // No successful sample on this transport.
		history[i] = resumeSample{now, 1200 * time.Millisecond}
		choose(i ^ 1) // Less than twice as fast.
		history[i] = resumeSample{now, 300 * time.Millisecond}
		choose(i)
		history[i^1] = resumeSample{now, 800 * time.Millisecond}
		choose(i ^ 1) // Both quick enough.
		history[i^1] = resumeSample{now.Add(-30 * time.Second), 2 * time.Second}
		choose(i ^ 1)
		history[i^1] = resumeSample{now, 2 * time.Second}
		history[i].at = now.Add(-time.Minute)
		choose(i ^ 1)
	}
}

// Two foreground pages arrive while the comparison is running. The next
// reserve request must be a full spacing beyond the overlap's original GET.
func TestTrialHedgeSpacing(t *testing.T) {
	for _, gap := range []int{hedgeSpacing - 1, hedgeSpacing} {
		t.Run(strconv.Itoa(gap), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const prefix = 3 * pageSize // startup and a slow 64 KiB prefix
				cut := prefix + gap
				payload := make([]byte, 13*pageSize)
				for i := range payload {
					payload[i] = byte(i % 251)
				}
				var paths [2]Path
				var gets atomic.Int32
				for i := range paths {
					paths[i] = Path{Address: "localhost", Transport: roundTrip(func(q *http.Request) (*http.Response, error) {
						res := &http.Response{TLS: testState(), ProtoMajor: 3 - i, StatusCode: 204, Header: make(http.Header), Body: http.NoBody}
						if q.Method == "POST" {
							return res, nil
						}
						res.Header.Set(flowHeader, flowVersion)
						res.StatusCode = 200
						var parts []io.Reader
						add := func(d time.Duration, data []byte) {
							parts = append(parts, &heldFrame{q.Context(), d, bytes.NewReader(data)})
						}
						var pos int
						pages := func(end int, d time.Duration) {
							for pos < end {
								n := min(pageSize, end-pos)
								add(d, binary.BigEndian.AppendUint32(nil, uint32(n)))
								add(0, payload[pos:pos+n])
								pos += n
							}
						}
						n := gets.Add(1)
						switch n {
						case 1:
							pages(len(payload), 575*time.Millisecond)
						case 2:
							time.Sleep(260 * time.Millisecond)
							pos = prefix
							pages(prefix+3*pageSize, 330*time.Millisecond)
							pages(cut, 50*time.Millisecond)
							add(0, binary.BigEndian.AppendUint32(nil, pageSize))
							add(2*time.Second, payload[cut:cut+pageSize])
							pos += pageSize
							pages(len(payload), 0)
						case 3:
							pos = cut
							pages(len(payload), 0)
						default:
							return nil, io.ErrUnexpectedEOF
						}
						want := []int{0, prefix, cut}[n-1]
						if q.Method != "GET" || i != int((n-1)%2) || !strings.HasSuffix(q.URL.Path, "/flow"+partKey(uint64(want))) {
							t.Error("wrong retry cursor")
						}
						add(0, binary.BigEndian.AppendUint32(nil, endFrame))
						res.Body = io.NopCloser(io.MultiReader(parts...))
						return res, nil
					})}
				}
				c := NewClient(paths, 12*time.Second)
				c.Stall = 4 * time.Second
				c.History = new(PathHistory)
				c.HedgeFrames, c.PreferH2, c.TraceDownload = true, true, true
				for i := range paths {
					c.ready[i].Store(true)
					c.negotiated[i].Store(true)
				}
				ep := new(memory)
				err := c.downloadFlow(t.Context(), ep)
				synctest.Wait()
				tries, wins, wait, _ := c.FrameHedges()
				want, delay := uint64(1), int64(0)
				if gap == hedgeSpacing {
					want, delay = 2, 1000
				}
				if err != nil || !bytes.Equal(ep.dst.Bytes(), payload) || tries != want || wins != want || wait != delay || c.Stalls() != 0 || c.retries.Load() != 0 {
					t.Fatalf("gap=%d err=%v tries=%d wins=%d wait=%d", gap, err, tries, wins, wait)
				}
			})
		})
	}
}
