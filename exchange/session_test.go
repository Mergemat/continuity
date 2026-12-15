package exchange

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type echo struct {
	*io.PipeReader
	*io.PipeWriter
}

func (e echo) Close() error      { return errors.Join(e.PipeReader.Close(), e.PipeWriter.Close()) }
func (e echo) CloseWrite() error { return e.PipeWriter.Close() }

type memory struct {
	src *bytes.Reader
	dst bytes.Buffer
}

func (m *memory) Read(p []byte) (int, error)  { return m.src.Read(p) }
func (m *memory) Write(p []byte) (int, error) { return m.dst.Write(p) }
func (*memory) Close() error                  { return nil }
func (*memory) CloseWrite() error             { return nil }

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func testState() *tls.ConnectionState {
	cert := &x509.Certificate{Raw: []byte("test")}
	return &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
}

func TestExchange(t *testing.T) {
	for _, scenario := range []string{"normal", "one path", "lost PUT ack", "lost GET", "both failed", "empty"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			r, w := io.Pipe()
			server := NewSession(ctx, echo{r, w})
			defer server.Close()
			var dropped atomic.Bool
			var paths [2]Path
			for i := range paths {
				paths[i] = Path{Address: "localhost", Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
					if scenario == "both failed" || (scenario == "one path" && i == 0) {
						return nil, io.ErrClosedPipe
					}
					req.TLS = testState()
					req.ProtoMajor = 2 + i
					if req.Body == nil {
						req.Body = http.NoBody
					}
					defer req.Body.Close()
					if req.Method == "PUT" && req.URL.Path[33:] == "/0" {
						time.Sleep(4 * time.Millisecond)
					}
					rec := httptest.NewRecorder()
					server.ServeHTTP(rec, req)
					if ((scenario == "lost PUT ack" && req.Method == "PUT" && rec.Code == 204) || (scenario == "lost GET" && req.Method == "GET" && rec.Code == 200)) && dropped.CompareAndSwap(false, true) {
						return nil, io.ErrUnexpectedEOF
					}
					res := rec.Result()
					res.TLS = req.TLS
					res.ProtoMajor = req.ProtoMajor
					return res, nil
				})}
			}
			b := make([]byte, chunk*20+13)
			if scenario == "empty" {
				b = nil
			}
			rand.Read(b)
			ep := &memory{src: bytes.NewReader(b)}
			client := NewClient(paths, 3*time.Second)
			client.BlocksOnly = true
			err := client.Run(ctx, ep)
			if scenario == "both failed" {
				if err == nil {
					t.Fatal("both unavailable")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(ep.dst.Bytes(), b) {
				t.Fatal("corruption or duplicate delivery")
			}
			if err := server.Wait(); err != nil {
				t.Fatal(err)
			}
			if scenario == "lost PUT ack" || scenario == "lost GET" {
				if _, n := client.Counts(); n == 0 || !dropped.Load() {
					t.Fatal("missing retry")
				}
			}
		})
	}
}

func TestReject(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	ep := &memory{src: bytes.NewReader(nil)}
	s := NewSession(ctx, ep)
	defer s.Close()
	if code := s.put(ctx, window, nil, time.Now()); code != 409 {
		t.Fatal(code)
	}
	if code := s.put(ctx, 0, []byte("a"), time.Now()); code != 204 {
		t.Fatal(code)
	}
	if code := s.put(ctx, 0, []byte("b"), time.Now()); code != 409 {
		t.Fatal(code)
	}
	if code := s.put(ctx, 0, []byte("a"), time.Now()); code != 204 {
		t.Fatal(code)
	}
	if ep.dst.String() != "a" {
		t.Fatal("duplicate local write")
	}
	for i, want := range []int{403, 200, 403, 403} {
		rec := httptest.NewRecorder()
		url := "https://localhost/00000000000000000000000000000000"
		if i == 3 {
			url = "https://localhost/11111111111111111111111111111111"
		}
		req := httptest.NewRequest("HEAD", url, nil)
		req.ProtoMajor = 2
		if i > 0 {
			req.TLS = testState()
		}
		if i == 2 {
			req.TLS.PeerCertificates[0].Raw = []byte("other")
		}
		s.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("case %d: status %d", i, rec.Code)
		}
	}
}

// A path can be silent after both successful handshakes. Avoid waiting
// through the entire transport deadline to resume a short exchange.
func TestSilentPath(t *testing.T) {
	broken := roundTrip(func(req *http.Request) (*http.Response, error) {
		<-req.Context().Done()
		return nil, req.Context().Err()
	})
	other := roundTrip(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, TLS: testState(), ProtoMajor: 2, ContentLength: 3, Body: io.NopCloser(bytes.NewReader([]byte("abc")))}, nil
	})
	c := NewClient([2]Path{{Address: "localhost", Transport: broken}, {Address: "localhost", Transport: other}}, time.Second*5)
	c.Stall = 40 * time.Millisecond
	c.ready[1].Store(true)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	data, status, err := c.do(ctx, "GET", "/0", nil)
	if err != nil || status != 200 || string(data) != "abc" || c.Stalls() != 1 || c.Active() != 1 {
		t.Fatalf("bad recovery: %q %d %v, %d stalls", data, status, err, c.Stalls())
	}
}

func TestIdleAfterBurst(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	var first, speculative atomic.Int32
	allStarted := make(chan struct{})
	burst := bytes.Repeat([]byte{'a'}, 8192)
	p := Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		status := http.StatusOK
		var body []byte
		switch r.URL.Path[33:] {
		case "/0":
			body = burst
		case "/1":
			switch first.Add(1) {
			case 1:
				select {
				case <-allStarted:
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
				status = http.StatusAccepted
			case 2, 3:
				status = http.StatusAccepted
			default:
				body = []byte("tail")
			}
		default:
			count := speculative.Add(1)
			if count <= window-1 {
				if count == window-1 {
					close(allStarted)
				}
				<-r.Context().Done()
				return nil, r.Context().Err()
			}
			status = http.StatusNoContent
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(body)), ProtoMajor: 2, TLS: testState(), ContentLength: int64(len(body))}, nil
	})}
	c := NewClient([2]Path{p, p}, time.Second)
	ep := new(memory)
	if err := c.download(ctx, ep); err != nil {
		t.Fatal(err)
	}
	if speculative.Load() != window || first.Load() != 4 || !bytes.Equal(ep.dst.Bytes(), append(burst, []byte("tail")...)) {
		t.Fatalf("idle requests or ordering: speculative=%d first=%d bytes=%d", speculative.Load(), first.Load(), ep.dst.Len())
	}
}
