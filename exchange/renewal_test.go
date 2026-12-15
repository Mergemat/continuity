package exchange

import (
	"encoding/binary"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// The gateway sees the request when it arrives. A slowly consumed body
// must not make an old upload look like a fresh lease renewal.
type delayedUpload struct {
	*strings.Reader
	delay time.Duration
}

func (r delayedUpload) Read(p []byte) (int, error) {
	if r.Len() > 0 {
		time.Sleep(r.delay)
	}
	return r.Reader.Read(p)
}

func TestCursorRenewal(t *testing.T) {
	for _, tc := range []struct {
		name     string
		requests int // one every twenty seconds
		want     time.Duration
	}{
		{"idle", 0, 30 * time.Second},
		{"upload", 4, 110 * time.Second},
		{"slow upload", 1, 50 * time.Second},
		{"late upload", 1, 30 * time.Second},
		{"duplicate upload", 2, 50 * time.Second},
		{"credit", 1, 50 * time.Second},
		{"duplicate credit", 2, 50 * time.Second},
		{"stale", 1, 30 * time.Second},
		{"invalid", 1, 30 * time.Second},
		{"wrong peer", 1, 30 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, w := io.Pipe()
				s := NewSession(t.Context(), echo{r, w})
				defer s.Close()
				s.ServeHTTP(httptest.NewRecorder(), flowRequest("HEAD", ""))
				start := time.Now()
				done := make(chan time.Duration, 1)
				rec := httptest.NewRecorder()
				go func() {
					s.ServeHTTP(rec, flowRequest("GET", "/flow/0"))
					done <- time.Since(start)
				}()
				synctest.Wait()
				if _, err := w.Write([]byte("x")); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				for i := range tc.requests {
					time.Sleep(20 * time.Second)
					req := flowRequest("POST", "/flow/1")
					code := 204
					switch tc.name {
					case "upload", "duplicate upload", "slow upload", "late upload":
						seq := uint64(i)
						if tc.name == "duplicate upload" {
							seq = 0
						}
						req = flowRequest("PUT", partKey(seq))
						var body io.Reader = strings.NewReader("x")
						if tc.name == "slow upload" {
							body = delayedUpload{strings.NewReader("x"), 6 * time.Second}
						} else if tc.name == "late upload" {
							body = delayedUpload{strings.NewReader("x"), 12 * time.Second}
						}
						req.Body = io.NopCloser(body)
					case "stale":
						req = flowRequest("POST", "/flow/0")
					case "invalid":
						req = flowRequest("POST", "/flow/99")
						code = 409
					case "wrong peer":
						req.TLS.PeerCertificates[0].Raw = []byte("different")
						code = 403
					}
					out := httptest.NewRecorder()
					s.ServeHTTP(out, req)
					if out.Code != code {
						t.Fatalf("got status %d, want %d", out.Code, code)
					}
				}
				select {
				case elapsed := <-done:
					body := rec.Body.Bytes()
					if rec.Code != 200 || len(body) < 4 || binary.BigEndian.Uint32(body[len(body)-4:]) != rotateFrame {
						t.Fatal("response ended without renewal")
					}
					if elapsed < tc.want || elapsed > tc.want+2*time.Second {
						t.Fatalf("renewal at %v, want around %v", elapsed, tc.want)
					}
				case <-time.After(34 * time.Second):
					t.Fatal("no renewal after activity stopped")
				}
			})
		})
	}
}
