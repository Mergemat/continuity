package exchange

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func flowRequest(method, key string) *http.Request {
	r := httptest.NewRequest(method, "https://localhost/"+strings.Repeat("a", 32)+key, nil)
	r.TLS = testState()
	r.ProtoMajor = 2
	r.Header.Set(flowHeader, flowVersion)
	return r
}

func TestFlowCursor(t *testing.T) {
	data := make([]byte, flowCredit+103)
	rand.Read(data)
	s := NewSession(t.Context(), &memory{src: bytes.NewReader(data)})
	defer s.Close()
	call := func(method, key string, want int) *httptest.ResponseRecorder {
		r := flowRequest(method, key)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, r)
		if rec.Code != want {
			t.Fatalf("%s %s: %d", method, key, rec.Code)
		}
		return rec
	}
	if call("HEAD", "", 200).Header().Get(flowHeader) != flowVersion {
		t.Fatal("flow not negotiated")
	}
	call("GET", "/0", 409)
	call("GET", "/flow/-1", 400)
	call("POST", "/flow/999999999", 409)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for {
		s.mu.Lock()
		full, ch := s.flow.end == flowCredit, s.changed
		s.mu.Unlock()
		if full {
			break
		}
		select {
		case <-ch:
		case <-ctx.Done():
			t.Fatal("did not fill credit")
		}
	}
	call("POST", "/flow/511", 204)
	call("POST", "/flow/3", 204)
	call("GET", "/flow/510", 409)
	body := call("GET", "/flow/511", 200).Body
	buf := new(bytes.Buffer)
	for {
		var n uint32
		if err := binary.Read(body, binary.BigEndian, &n); err != nil {
			t.Fatal(err)
		}
		if n == endFrame {
			break
		}
		if n > pageSize {
			t.Fatal(n)
		}
		if _, err := io.CopyN(buf, body, int64(n)); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(buf.Bytes(), data[511:]) || body.Len() != 0 {
		t.Fatal("wraparound corruption")
	}
}

type limitedBody struct {
	io.Reader
	io.Closer
}

// Run a real TLS HTTP/2 server. Interrupt the download in the middle of
// a frame, then lose the first credit receipt after the server accepts it.
func TestResumeFlow(t *testing.T) {
	data := make([]byte, flowCredit*3+173)
	rand.Read(data)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	s := NewSession(ctx, &memory{src: bytes.NewReader(data)})
	defer s.Close()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The fixture supplies an authenticated peer after the TLS handshake.
		r.TLS = testState()
		s.ServeHTTP(w, r)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	tr := srv.Client().Transport
	var paths [2]Path
	var gets, posts, first, second atomic.Int32
	var resumed atomic.Uint64
	for i := range paths {
		paths[i] = Path{Address: srv.Listener.Addr().String(), Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
			resp, err := tr.RoundTrip(req)
			if err != nil {
				return nil, err
			}
			switch req.Method {
			case "GET":
				switch gets.Add(1) {
				case 1:
					first.Store(int32(i))
					resp.Body = limitedBody{io.LimitReader(resp.Body, pageSize+4+115), resp.Body}
				case 2:
					second.Store(int32(i))
					_, raw, _ := strings.Cut(req.URL.Path, "/flow/")
					cursor, _ := strconv.ParseUint(raw, 10, 64)
					resumed.Store(cursor)
				}
			case "POST":
				if posts.Add(1) == 1 {
					resp.Body.Close()
					return nil, io.ErrUnexpectedEOF
				}
			}
			return resp, nil
		})}
	}
	c := NewClient(paths, 4*time.Second)
	ep := &memory{src: bytes.NewReader(nil)}
	if err := c.Run(ctx, ep); err != nil {
		t.Fatal(err)
	}
	_, retries := c.Counts()
	if !c.Streaming() || !bytes.Equal(data, ep.dst.Bytes()) || retries < 2 || resumed.Load() != pageSize || first.Load() == second.Load() || gets.Load() != 2 {
		t.Fatalf("bytes=%d, retries=%d, resume=%d, gets=%d", ep.dst.Len(), retries, resumed.Load(), gets.Load())
	}
}

type failedWriter struct{ memory }

func (*failedWriter) Write([]byte) (int, error) { return 1, io.ErrShortWrite }

func TestFlowErrors(t *testing.T) {
	for _, kind := range []string{"truncated", "oversize", "local", "renew", "silent"} {
		t.Run(kind, func(t *testing.T) {
			var gets atomic.Int32
			p := Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				n := gets.Add(1)
				var body bytes.Buffer
				switch kind {
				case "truncated":
					body.Write([]byte{0, 0})
				case "oversize":
					binary.Write(&body, binary.BigEndian, uint32(pageSize+1))
				case "local":
					body.Write([]byte{0, 0, 0, 2, 1, 2})
				case "silent", "renew":
					if n == 1 {
						if kind == "silent" {
							<-r.Context().Done()
							return nil, r.Context().Err()
						}
						binary.Write(&body, binary.BigEndian, rotateFrame)
					} else {
						binary.Write(&body, binary.BigEndian, uint32(0))
						binary.Write(&body, binary.BigEndian, endFrame)
					}
				}
				h := make(http.Header)
				h.Set(flowHeader, flowVersion)
				return &http.Response{TLS: testState(), ProtoMajor: 3, Header: h, StatusCode: 200, Body: io.NopCloser(&body)}, nil
			})}
			c := NewClient([2]Path{p, p}, 3*time.Second)
			c.ready[1].Store(true)
			c.Stall = 50 * time.Millisecond
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			err := c.downloadFlow(ctx, new(failedWriter))
			_, retries := c.Counts()
			switch kind {
			case "silent":
				if err != nil || c.Stalls() != 1 || retries != 1 || c.Active() != 1 {
					t.Fatal(err, c.Stalls(), retries)
				}
			case "renew":
				if err != nil || retries != 0 || gets.Load() != 2 {
					t.Fatal(err, retries)
				}
			case "local":
				if !errors.Is(err, io.ErrShortWrite) || retries != 0 {
					t.Fatal(err, retries)
				}
			case "oversize":
				if !errors.Is(err, errRejected) || retries != 0 {
					t.Fatal(err, retries)
				}
			case "truncated":
				if err == nil || retries != 1 {
					t.Fatal(err, retries)
				}
			}
		})
	}
}
