package exchange

import (
	"bytes"
	"context"
	"crypto/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// Pace encrypted socket reads across all HTTP/2 streams after the HEAD.
// Request body reads on the client remain free to run ahead of the link.
type pacedListener struct {
	net.Listener
	windowTime atomic.Int64
}

func (l *pacedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &pacedUploadConn{Conn: c, link: l}, nil
}

type pacedUploadConn struct {
	net.Conn
	link *pacedListener
	next time.Time
}

const bufferedPayload = 256 << 10

func (c *pacedUploadConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if d := time.Duration(c.link.windowTime.Load()); d > 0 && n > 0 {
		if c.next.IsZero() {
			c.next = time.Now()
		}
		c.next = c.next.Add(d * time.Duration(n) / bufferedPayload)
		time.Sleep(time.Until(c.next))
	}
	return n, err
}

// UPLOAD_BUFFER_LAB=1 go test -run '^TestUploadBufferedWindow$' -v -count=1 ./exchange
// Set UPLOAD_BUFFER_LAB=64 for a 64 Kibit/s check instead.
// A 128 Kibit/s uplink needs 16 s for 256 KiB before HTTP/2 and TLS
// overhead. Use real time to preserve the client's adaptation thresholds.
func TestUploadBufferedWindow(t *testing.T) {
	slow := 16 * time.Second
	switch os.Getenv("UPLOAD_BUFFER_LAB") {
	case "1":
	case "64":
		slow *= 2
	default:
		t.Skip("set UPLOAD_BUFFER_LAB=1 for paced HTTP/2 uploads")
	}
	for _, tc := range []struct {
		name  string
		drain time.Duration
	}{
		{"fast", 100 * time.Millisecond},
		{"slow", slow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent, stop := context.WithTimeout(t.Context(), tc.drain+25*time.Second)
			defer stop()
			dst := &memory{src: bytes.NewReader(nil)}
			session := NewSession(parent, dst)
			var paths [2]Path
			var primary *pacedListener
			for i := range paths {
				srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					r.TLS = testState()
					session.ServeHTTP(w, r)
				}))
				if i == 0 {
					primary = &pacedListener{Listener: srv.Listener}
					srv.Listener = primary
				}
				srv.EnableHTTP2 = true
				srv.StartTLS()
				defer srv.Close()
				paths[i] = Path{Address: srv.Listener.Addr().String(), Transport: srv.Client().Transport}
			}
			c := NewClient(paths, 12*time.Second)
			c.Stall = 4 * time.Second
			c.History = new(PathHistory)
			for i := range paths {
				if _, _, err := c.request(parent, i, "HEAD", "", nil, false); err != nil {
					t.Fatal(err)
				}
			}
			var written, beforeReply, replyAt atomic.Int64
			beforeReply.Store(-1)
			var start time.Time
			// Count only primary data PUTs. The first response may be
			// from the reserve if all original requests time out.
			for i, path := range paths {
				c.paths[i].Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
					trace := &httptrace.ClientTrace{
						WroteRequest: func(info httptrace.WroteRequestInfo) {
							if i == 0 && info.Err == nil {
								written.Add(r.ContentLength)
							}
						},
						GotFirstResponseByte: func() {
							if beforeReply.CompareAndSwap(-1, written.Load()) {
								replyAt.Store(int64(time.Since(start)))
							}
						},
					}
					return path.Transport.RoundTrip(r.WithContext(httptrace.WithClientTrace(r.Context(), trace)))
				})
			}
			ctx, cancel := context.WithCancelCause(parent)
			defer cancel(nil)
			buf := make([]byte, bufferedPayload)
			rand.Read(buf)
			primary.windowTime.Store(int64(tc.drain))
			start = time.Now()
			err := c.upload(ctx, &memory{src: bytes.NewReader(buf)}, cancel, 0)
			elapsed := time.Since(start)
			attempts, retries := c.Counts()
			t.Logf("nominal_drain=%v elapsed=%v first_reply=%v bytes_before_reply=%d PUTs=%d retries=%d",
				tc.drain, elapsed, time.Duration(replyAt.Load()), beforeReply.Load(), attempts-2, retries)
			session.Close()
			if err != nil {
				t.Fatal(err)
			}
			if beforeReply.Load() <= 0 {
				t.Fatal("no data PUT observed before first response")
			}
			if !bytes.Equal(buf, dst.dst.Bytes()) {
				t.Fatal("duplicate or corrupt delivery")
			}
			if retries == 0 && elapsed < tc.drain*95/100 {
				t.Fatal("upload bypassed link pacing")
			}
			if retries != 0 {
				t.Fatal("unexpected retries on a continuously draining link")
			}
		})
	}
}
