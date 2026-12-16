package exchange

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Put a real Session behind the two transports. The first PUT commits
// before its reply disappears. While the second reply is in flight,
// deliver a frame on the connection restored by the cursor reader.
func TestRestoredUploadReceipt(t *testing.T) {
	for _, tc := range []struct {
		name    string
		calls   int
		success bool
	}{
		{"lost reply", 3, true},
		{"normal cursor", 3, true},
		{"lost again", 3, false},
		{"headers only", 2, false},
		{"unrelated frame", 2, false},
		{"previously restored", 2, false},
		{"after credit", 2, false},
		{"removed", 2, false},
		{"no longer active", 2, false},
		{"rejected", 2, false},
		{"cancelled", 2, false},
		{"EOF", 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			origin := &memory{src: bytes.NewReader(nil)}
			server := NewSession(ctx, origin)
			defer server.Close()
			data := []byte("write exactly once")
			if tc.name == "EOF" {
				data = nil
			}
			var c *Client
			restore := func() {
				if tc.name != "unrelated frame" {
					c.received.Store(1)
				}
				if tc.name != "normal cursor" && tc.name != "unrelated frame" {
					c.restored.Store(2)
				}
				if err := c.receive(ctx, 1, new(memory), make(chan uint64, 1), make([]byte, pageSize), false, false, nil, nil); err != nil {
					t.Fatal(err)
				}
			}
			var paths [2]Path
			attempts := 0
			for i := range paths {
				paths[i] = Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					if r.Method == "GET" {
						b := []byte("resume")
						if tc.name == "headers only" {
							b = nil
						}
						return &http.Response{StatusCode: 200, ProtoMajor: 2, TLS: testState(), Header: http.Header{flowHeader: {flowVersion}}, Body: io.NopCloser(bytes.NewReader(trialFrames(b, true)))}, nil
					}
					r.ProtoMajor = 3 - i
					r.TLS = testState()
					if r.Body != nil {
						defer r.Body.Close()
					}
					rec := httptest.NewRecorder()
					server.ServeHTTP(rec, r)
					res := rec.Result()
					res.TLS = r.TLS
					res.ProtoMajor = r.ProtoMajor
					if r.Method == "HEAD" {
						return res, nil
					}
					attempts++
					if r.Method != "PUT" || r.URL.Path != "/"+c.id+"/0" || rec.Code != 204 || attempts > 3 || i != attempts%2 {
						t.Fatalf("unexpected request %s, attempt %d, path %d, status %d", r.Method, attempts, i, rec.Code)
					}
					if attempts == 2 {
						if tc.name != "previously restored" && tc.name != "after credit" {
							restore()
						}
						switch tc.name {
						case "removed":
							c.lost[1].Store(true)
						case "no longer active":
							c.active.Store(0)
						case "rejected":
							res.StatusCode = 409
							return res, nil
						case "cancelled":
							cancel()
						}
					}
					if attempts == 3 && tc.name != "lost again" {
						return res, nil
					}
					res.Body.Close()
					return nil, io.ErrUnexpectedEOF
				})}
			}
			c = NewClient(paths, time.Second)
			c.PreferH2 = true
			c.active.Store(1)
			c.streaming.Store(true)
			for i := range paths {
				if _, _, err := c.request(ctx, i, "HEAD", "", nil, false); err != nil {
					t.Fatal(err)
				}
			}
			if tc.name == "previously restored" || tc.name == "after credit" {
				restore()
				if tc.name == "after credit" {
					c.restored.Store(0)
				}
			}
			_, _, err := c.do(ctx, "PUT", "/0", data)
			if (err == nil) != tc.success || attempts != tc.calls || !bytes.Equal(origin.dst.Bytes(), data) || tc.name == "rejected" && !errors.Is(err, errRejected) {
				t.Fatalf("%d attempts, %d target bytes, err %v", attempts, origin.dst.Len(), err)
			}
		})
	}
}

// The final opportunity must preserve ordinary retry order and cannot
// rearm itself on the same progress.
func TestResumedUploadPaths(t *testing.T) {
	for _, name := range []string{"new frame", "another family", "unconfirmed", "old frame"} {
		t.Run(name, func(t *testing.T) {
			var c *Client
			var attempts []byte
			var paths [4]Path
			for i := range paths {
				paths[i] = Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					defer r.Body.Close()
					attempts = append(attempts, byte(i)+'0')
					if len(attempts) > 5 {
						t.Fatal("unbounded upload retries")
					}
					if len(attempts) == 2 {
						c.received.Store(2)
						switch name {
						case "new frame":
							c.resumedFrame[0].Store(2)
						case "another family":
							c.resumedFrame[1].Store(2)
						case "unconfirmed":
							c.resumedFrame[0].Store(2)
							c.negotiated[1].Store(false)
						}
					}
					return nil, io.ErrUnexpectedEOF
				})}
			}
			c = NewDualClient([2]Path(paths[:2]), [2]Path(paths[2:]), time.Second)
			c.PreferH2 = true
			c.active.Store(1)
			c.streaming.Store(true)
			c.received.Store(1)
			c.resumedFrame[0].Store(1)
			for i := range paths {
				c.ready[i].Store(true)
				c.negotiated[i].Store(true)
			}
			_, _, err := c.do(t.Context(), "PUT", "/1", []byte("pending"))
			want := "1302"
			if name == "new frame" {
				want = "13021"
			}
			if err == nil || string(attempts) != want || c.SamePathRetries() != uint64(len(want)-4) {
				t.Fatalf("attempts %s, repeats %d, err %v", attempts, c.SamePathRetries(), err)
			}
		})
	}
}
