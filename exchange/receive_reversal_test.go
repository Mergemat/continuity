package exchange

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type resumeTransport struct {
	roundTrip
	attempts int
}

func (tr *resumeTransport) ResumeFlow(req *http.Request, verify func(*http.Response) bool) (*http.Response, error) {
	tr.attempts++
	res, err := tr.roundTrip(req)
	if err == nil && !verify(res) {
		res.Body.Close()
		return nil, errRejected
	}
	return res, err
}

// A failed stream may resume on a separate TCP connection only after
// local delivery. A retry before the first frame uses the ordinary pool.
func TestResumeTransportCursor(t *testing.T) {
	for _, prefix := range []string{"", "data"} {
		t.Run(map[bool]string{true: "committed", false: "empty"}[prefix != ""], func(t *testing.T) {
			var paths [2]Path
			var calls [2]int
			var transports [2]*resumeTransport
			for i := range paths {
				tr := &resumeTransport{roundTrip: func(r *http.Request) (*http.Response, error) {
					calls[i]++
					off, data := 0, prefix
					if i == 1 {
						off, data = len(prefix), "more"
					}
					if r.Method != "GET" || r.Body != nil || !strings.HasSuffix(r.URL.Path, "/flow"+partKey(uint64(off))) {
						t.Fatal("wrong cursor request")
					}
					var b []byte
					if len(data) > 0 {
						b = trialFrames([]byte(data), i == 1)
					}
					return &http.Response{StatusCode: 200, ProtoMajor: 3 - i, TLS: testState(), Header: http.Header{flowHeader: {flowVersion}}, Body: io.NopCloser(bytes.NewReader(b))}, nil
				}}
				transports[i] = tr
				paths[i] = Path{Address: "localhost", Transport: tr}
			}
			c := NewClient(paths, 12*time.Second)
			c.streaming.Store(true)
			for i := range c.paths {
				c.ready[i].Store(true)
				c.negotiated[i].Store(true)
			}
			ep := new(memory)
			if err := c.downloadFlow(t.Context(), ep); err != nil {
				t.Fatal(err)
			}
			want := 0
			if prefix != "" {
				want = 1
			}
			if ep.dst.String() != prefix+"more" || calls != [2]int{1, 1} || transports[0].attempts != 0 || transports[1].attempts != want || c.confirmed.Load() != uint64(len(prefix)) {
				t.Fatalf("calls %v, resume %d/%d, bytes %d, cursor %d", calls, transports[0].attempts, transports[1].attempts, ep.dst.Len(), c.confirmed.Load())
			}
		})
	}
}

type returningCarrier struct {
	resumeTransport
	withdrawn int
}

func (tr *returningCarrier) WithdrawResume() bool {
	tr.withdrawn++
	return true // the download must bound its own retry even for a buggy carrier
}

type shortDelivery struct{ *memory }

func (ep shortDelivery) Write(b []byte) (int, error) {
	if ep.dst.Len() > 0 {
		return 0, io.ErrClosedPipe
	}
	return ep.memory.Write(b)
}

func TestFailedCursorStandby(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		get        [2]int
		withdraw   int
		fail       bool
	}{
		{"headers", "ac", [2]int{1, 2}, 1, false},
		{"partial", "abc", [2]int{2, 2}, 1, false},
		{"recovered", "abc", [2]int{2, 1}, 1, false},
		{"both lost", "ab", [2]int{2, 2}, 1, true},
		{"rejected", "a", [2]int{1, 1}, 0, true},
		{"write failure", "a", [2]int{1, 1}, 0, true},
		{"cancel", "a", [2]int{1, 1}, 0, true},
		{"unavailable", "ab", [2]int{2, 1}, 1, true},
		{"later rejection", "ab", [2]int{2, 1}, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var get [2]int
			var c *Client
			var tr returningCarrier
			var paths [2]Path
			for i := range paths {
				fn := roundTrip(func(r *http.Request) (*http.Response, error) {
					get[i]++
					if get[i] > 2 || r.Method != "GET" || r.Body != nil || !strings.HasSuffix(r.URL.Path, "/flow"+partKey(c.received.Load())) {
						t.Fatal("unexpected cursor retry")
					}
					data, status := "a", 200
					if i == 1 {
						data = "b"
					}
					if get[i] == 2 {
						data = "c"
						if i == 0 {
							if tc.name == "unavailable" {
								c.lost[1].Store(true)
							}
							if tc.name == "later rejection" {
								status = 403
							} else if tc.name != "recovered" {
								return nil, io.ErrClosedPipe
							}
						} else if tc.name == "both lost" {
							return nil, io.ErrClosedPipe
						}
					} else if i == 1 {
						switch tc.name {
						case "rejected":
							status = 403
						case "cancel":
							cancel()
							return nil, context.Canceled
						case "headers":
							data = ""
						}
					}
					b := trialFrames([]byte(data), get[i] == 2)
					if i == 1 && get[i] == 1 && tc.name == "partial" {
						b = append(b, 0, 0, 0, 2, 'x')
					}
					return &http.Response{TLS: testState(), StatusCode: status, ProtoMajor: 3 - i, Header: http.Header{flowHeader: {flowVersion}}, Body: io.NopCloser(bytes.NewReader(b))}, nil
				})
				paths[i] = Path{Address: "localhost", Transport: fn}
				if i == 1 {
					tr.roundTrip = fn
					paths[i].Transport = &tr
				}
			}
			c = NewClient(paths, time.Second)
			c.streaming.Store(true)
			for i := range paths {
				c.ready[i].Store(true)
				c.negotiated[i].Store(true)
			}
			ep := new(memory)
			var local Endpoint = ep
			if tc.name == "write failure" {
				local = shortDelivery{ep}
			}
			err := c.downloadFlow(ctx, local)
			if (err != nil) != tc.fail || ep.dst.String() != tc.want || get != tc.get || tr.withdrawn != tc.withdraw {
				t.Fatalf("%q, %v GETs, %d withdrawals, err %v", ep.dst.String(), get, tr.withdrawn, err)
			}
		})
	}
}

func TestRestoredCredit(t *testing.T) {
	var requests int
	tr := roundTrip(func(r *http.Request) (*http.Response, error) {
		requests++
		code := 204
		if requests == 2 {
			code = 403
		}
		return &http.Response{StatusCode: code, TLS: testState(), ProtoMajor: 2, Body: http.NoBody}, nil
	})
	paths := [2]Path{{Address: "localhost", Transport: tr}, {Address: "localhost", Transport: tr}}
	c := NewClient(paths, time.Second)
	c.active.Store(1)
	c.restored.Store(2)
	if _, _, err := c.do(t.Context(), "PUT", "/1", []byte("a")); err != nil || c.restored.Load() != 2 {
		t.Fatal("upload cleared credit guard")
	}
	if _, _, err := c.doWithCredit(t.Context(), "POST", "/flow/1", nil, 1); err == nil || c.restored.Load() != 2 {
		t.Fatal("rejection cleared credit guard")
	}
	if _, _, err := c.doWithCredit(t.Context(), "POST", "/flow/2", nil, 2); err != nil || c.restored.Load() != 0 || requests != 3 {
		t.Fatal("missing or repeated credit")
	}
}
