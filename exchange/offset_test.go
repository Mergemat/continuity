package exchange

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestPreviewOffsets(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset string
		code   int
	}{
		{"first", "32768", 200}, {"last", "393216", 200},
		{"too far", "425984", 400}, {"zero", "0", 400},
		{"not aligned", "32769", 400}, {"leading zero", "032768", 400},
		{"overflow", "4295000064", 400}, {"empty", "", 400}, {"negative", "-32768", 400},
		{"duplicate", "32768", 400}, {"no preview", "32768", 400},
		{"HTTP3", "32768", 400}, {"POST", "32768", 400}, {"start", "32768", 400},
		{"not buffered", "32768", 409},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const pos = 137
			shift, _ := strconv.Atoi(tc.offset)
			data := make([]byte, pos+pageSize+previewSample)
			if tc.name == "last" {
				data = make([]byte, pos+maxOffset+previewSample)
			} else if tc.name == "not buffered" {
				data = data[:len(data)-1]
			}
			for i := range data {
				data[i] = byte(i % 251)
			}
			s := &Session{ctx: t.Context(), flow: &flowBuffer{pages: make([][]byte, flowCredit/pageSize)}, outEOF: true, changed: make(chan struct{})}
			s.flow.append(data)
			req := flowRequest("GET", "/flow/137")
			req.ProtoMajor = 2
			req.Header.Set(offsetHeader, tc.offset)
			if tc.name != "no preview" {
				req.Header.Set(previewHeader, "1")
			}
			switch tc.name {
			case "duplicate":
				req.Header.Add(offsetHeader, tc.offset)
			case "HTTP3":
				req.ProtoMajor = 3
			case "POST":
				req.Method = "POST"
			}
			rec := httptest.NewRecorder()
			s.serveFlow(rec, req, "flow/137", tc.name == "start")
			if rec.Code != tc.code {
				t.Fatalf("status %d, want %d", rec.Code, tc.code)
			}
			if tc.code != 200 {
				if s.flow.base != 0 || rec.Body.Len() != 0 || len(rec.Header().Values(offsetHeader)) > 0 {
					t.Fatal("a refused offset changed credit or returned bytes")
				}
				return
			}
			if s.flow.base != pos || !exact(rec.Header(), offsetHeader, tc.offset) || !bytes.Equal(rec.Body.Bytes(), trialFrames(data[pos+shift:], true)) {
				t.Fatal("preview did not preserve the prefix or return exactly the requested range")
			}
			buf := make([]byte, pageSize)
			if n := s.flow.readAt(buf, pos); n != pageSize || !bytes.Equal(buf, data[pos:pos+n]) {
				t.Fatal("intervening bytes cannot be recovered")
			}
		})
	}
}

func TestPreviewOffsetDelivery(t *testing.T) {
	for _, test := range []string{"lead", "overlap", "old gateway", "duplicate grant", "ignored", "duplicate", "wrong", "slow", "no data", "busy", "unrequested", "foreground EOF", "deadline", "canceled"} {
		t.Run(test, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				data := make([]byte, 29*pageSize+19)
				if test == "foreground EOF" {
					data = data[:14*pageSize]
				}
				for i := range data {
					data[i] = byte(i % 251)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var gets, closed, checks, adopts atomic.Int32
				var paths [2]Path
				for i := range paths {
					paths[i] = Path{Address: "localhost", Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
						res := &http.Response{StatusCode: 200, Header: make(http.Header), TLS: testState(), ProtoMajor: 3 - i, Body: http.NoBody}
						res.Header.Set(flowHeader, flowVersion)
						if req.Method == "HEAD" {
							if i == 1 && test != "old gateway" {
								res.Header.Set(previewHeader, previewVersion)
								if test == "duplicate grant" {
									res.Header.Add(previewHeader, previewVersion)
								}
							}
							return res, nil
						}
						_, cursor, _ := strings.Cut(req.URL.Path, "/flow/")
						pos, err := strconv.Atoi(cursor)
						if err != nil {
							return nil, err
						}
						if req.Method == "POST" {
							res.StatusCode = 204
							if i == 1 && exact(req.Header, previewHeader, "adopt") {
								adopts.Add(1)
								if pos <= 15*pageSize {
									t.Errorf("premature adoption at %d", pos)
								}
							} else if i == 1 && gets.Load() == 0 {
								checks.Add(1)
								if pos != 13*pageSize || req.Header.Get(offsetHeader) != "" {
									t.Errorf("incorrect probe %d", pos)
								}
								if test == "busy" {
									<-req.Context().Done()
									return nil, req.Context().Err()
								}
								time.Sleep(120 * time.Millisecond)
							}
							return res, nil
						}
						delay := 180 * time.Millisecond
						if i == 1 {
							gets.Add(1)
							if !exact(req.Header, previewHeader, "1") || !exact(req.Header, offsetHeader, "65536") || pos != 13*pageSize {
								t.Errorf("invalid preview at %d, offset %q", pos, req.Header.Get(offsetHeader))
							}
							res.Header.Set(offsetHeader, "65536")
							pos += 2 * pageSize
							delay = time.Millisecond
							switch test {
							case "ignored":
								res.Header.Del(offsetHeader)
							case "duplicate":
								res.Header.Add(offsetHeader, "65536")
							case "wrong":
								res.Header.Set(offsetHeader, "32768")
							case "slow":
								delay = 160 * time.Millisecond
							case "overlap":
								time.Sleep(470 * time.Millisecond)
							case "no data":
								res.StatusCode = 409
							case "canceled":
								time.AfterFunc(20*time.Millisecond, cancel)
							}
						} else if test == "unrequested" {
							res.Header.Set(offsetHeader, "65536")
						}
						r := &flowReader{Reader: bytes.NewReader(trialFrames(data[min(pos, len(data)):], true)), ctx: req.Context(), delay: delay, closed: &closed}
						if i == 0 && test == "deadline" {
							head := &flowReader{Reader: bytes.NewReader(trialFrames(data[:13*pageSize], false)), ctx: req.Context(), delay: delay, closed: &closed}
							r.Reader = bytes.NewReader(trialFrames(data[13*pageSize:], true))
							res.Body = io.NopCloser(io.MultiReader(head, &heldFrame{req.Context(), 2300 * time.Millisecond, bytes.NewReader(nil)}, r))
						} else {
							res.Body = r
						}
						return res, nil
					})}
				}
				c := NewClient(paths, 12*time.Second)
				c.Stall = 4 * time.Second
				c.History = new(PathHistory)
				c.PreferH2, c.HedgeFrames, c.TraceDownload = true, true, true
				for i := range paths {
					if _, _, err := c.request(ctx, i, "HEAD", "", nil, false); err != nil {
						t.Fatal(err)
					}
				}
				ep := new(memory)
				err := c.downloadFlow(ctx, ep)
				synctest.Wait()
				if test == "unrequested" || test == "canceled" {
					if err == nil || !bytes.Equal(ep.dst.Bytes(), data[:ep.dst.Len()]) || c.received.Load() > 13*pageSize {
						t.Fatalf("unexpected delivery %d %v", ep.dst.Len(), err)
					}
					return
				}
				if err != nil || !bytes.Equal(ep.dst.Bytes(), data) || c.received.Load() != uint64(len(data)) {
					t.Fatalf("delivered %d of %d bytes, err %v", ep.dst.Len(), len(data), err)
				}
				wantChecks, wantGets := int32(1), int32(1)
				if test == "old gateway" || test == "duplicate grant" {
					wantChecks, wantGets = 0, 0
				}
				if test == "busy" {
					wantGets = 0
				}
				win := test == "lead" || test == "overlap"
				_, wins := c.SpeedChecks()
				if checks.Load() != wantChecks || gets.Load() != wantGets || (wins == 1) != win || (adopts.Load() == 1) != win {
					t.Fatalf("probes %d, previews %d, wins %d, adoptions %d", checks.Load(), gets.Load(), wins, adopts.Load())
				}
			})
		})
	}
}

func TestComparisonWindows(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    pace
		want time.Duration
	}{
		{"early receipt", pace{bytes: 2 * pageSize, wait: 800 * time.Millisecond}, 1200 * time.Millisecond},
		{"short", pace{bytes: 2*pageSize - 1, wait: time.Second}, 0},
		{"one slow page", pace{bytes: pageSize, wait: 2 * time.Second}, 0},
		{"below threshold", pace{bytes: 2 * pageSize, wait: 800*time.Millisecond - time.Nanosecond}, 0},
		{"cap", pace{bytes: 2 * pageSize, wait: 3 * time.Second}, 2 * time.Second},
		{"first complete", pace{windows: 1, previous: 1200 * time.Millisecond}, 1200 * time.Millisecond},
		{"two complete", pace{windows: 2, estimate: time.Second}, time.Second},
		{"startup", pace{windows: 3, estimate: 700 * time.Millisecond}, 0},
		{"mature", pace{windows: 4, estimate: 450 * time.Millisecond}, 450 * time.Millisecond},
		{"healthy", pace{windows: 5, estimate: 449 * time.Millisecond}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if w := tc.p.comparisonWindow(); w != tc.want {
				t.Errorf("window = %s, want %s", w, tc.want)
			}
		})
	}
	if previewOffset(0, time.Second) != pageSize || previewOffset(time.Second, 450*time.Millisecond) != maxOffset {
		t.Fatal("preview forecast must stay within bounds")
	}
}
