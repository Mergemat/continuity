package exchange

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// holdReceipt keeps the downstream silent until all expected bytes arrive.
type holdReceipt struct {
	bytes.Buffer
	full, closed chan struct{}
}

const heldBytes = 40 + (128 << 10)

func (e *holdReceipt) Write(b []byte) (int, error) {
	n, err := e.Buffer.Write(b)
	if e.Len() == heldBytes {
		close(e.full)
	}
	return n, err
}

func (e *holdReceipt) Read(p []byte) (int, error) {
	select {
	case <-e.closed:
		return 0, io.ErrClosedPipe
	case <-e.full:
		h := sha256.Sum256(e.Bytes())
		return copy(p, h[:]), io.EOF
	}
}

func (e *holdReceipt) Close() error      { close(e.closed); return nil }
func (e *holdReceipt) CloseWrite() error { return nil }

// UPLOAD_HOLD_LAB=1 go test -v -count=1 -run '^TestUploadHold$' ./exchange
// Set UPLOAD_HOLD_LAB=64 to halve the 128 Kibit/s uplink. Both logical
// paths use one warm HTTP/2 connection. A queued initial GET must survive
// the wait behind PUTs without replaying it on the same connection.
func TestUploadHold(t *testing.T) {
	rate := 16 * time.Second
	switch os.Getenv("UPLOAD_HOLD_LAB") {
	case "1":
	case "64":
		rate *= 2
	default:
		t.Skip("set UPLOAD_HOLD_LAB=1 for paced full-duplex HTTP/2")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 75*time.Second)
	defer cancel()
	h := new(PathHistory)
	var sessions sync.Map
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" && r.URL.Path == "/" {
			return
		}
		id, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		r.TLS = testState()
		w.Header().Set("Exchange-Connected", "1")
		session, ok := sessions.Load(id)
		if !ok || r.ProtoMajor != 2 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		session.(*Session).ServeHTTP(w, r)
	}))
	paced := &pacedListener{Listener: server.Listener}
	server.Listener = paced
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	tr := server.Client().Transport.(*http.Transport)
	tr.MaxConnsPerHost = 1
	warm, _ := http.NewRequestWithContext(ctx, "HEAD", server.URL, nil)
	r, err := tr.RoundTrip(warm)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.ProtoMajor != 2 {
		t.Fatal("missing HTTP/2")
	}
	var wg sync.WaitGroup
	gate := make(chan struct{})
	var start time.Time
	for i := range 3 {
		path := Path{Address: server.Listener.Addr().String(), Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			at := time.Since(start).Milliseconds()
			res, err := tr.RoundTrip(r)
			status := 0
			if res != nil {
				status = res.StatusCode
			}
			if r.Method == "GET" || err != nil || status >= 400 {
				t.Logf("client=%d method=%s size=%d start_ms=%d finish_ms=%d status=%d err=%v", i, r.Method, r.ContentLength, at, time.Since(start).Milliseconds(), status, err)
			}
			return res, err
		})}
		c := NewClient([2]Path{path, path}, 12*time.Second)
		c.History, c.Stall, c.TraceDownload = h, 4*time.Second, true
		e := &holdReceipt{full: make(chan struct{}), closed: make(chan struct{})}
		s := NewSession(ctx, e)
		defer s.Close()
		sessions.Store(c.id, s)
		wg.Go(func() {
			data := make([]byte, heldBytes)
			rand.Read(data)
			app := &memory{src: bytes.NewReader(data)}
			<-gate
			err := c.Connect(ctx, app, "localhost:8443", nil)
			_, retries := c.Counts()
			frame, _, _, beats := c.DownloadTimings()
			t.Logf("client=%d elapsed_ms=%d retries=%d stalls=%d max_queue_ms=%d frame_ms=%d beats=%d err=%v", i, time.Since(start).Milliseconds(), retries, c.Stalls(), c.UploadQueueWait(), frame, beats, err)
			want := sha256.Sum256(data)
			if err != nil || !c.Streaming() || !bytes.Equal(want[:], app.dst.Bytes()) {
				t.Error("incomplete exchange", i)
			}
			if retries != 0 || c.Stalls() != 0 {
				t.Error("unnecessary recovery on a draining link", i)
			}
		})
	}
	start = time.Now()
	paced.windowTime.Store(int64(rate))
	close(gate)
	wg.Wait()
}
