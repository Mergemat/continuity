package link

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/identity"
)

// The packet-lab fixture returns the challenge, the upload digest and the
// digest of an empty download. Reject extra bytes even on a valid prefix.
type uploadLabEndpoint struct {
	src                     *bytes.Reader
	receipt                 [96]byte
	n                       int
	sentEOF, gotEOF, closed bool
}

func (e *uploadLabEndpoint) Read(p []byte) (int, error) {
	n, err := e.src.Read(p)
	if err == io.EOF {
		e.sentEOF = true
	}
	return n, err
}
func (e *uploadLabEndpoint) Write(p []byte) (int, error) {
	if e.gotEOF || len(p) > len(e.receipt)-e.n {
		return 0, io.ErrShortBuffer
	}
	e.n += copy(e.receipt[e.n:], p)
	return len(p), nil
}
func (e *uploadLabEndpoint) CloseWrite() error { e.gotEOF = true; return nil }
func (e *uploadLabEndpoint) Close() error      { e.closed = true; return nil }

// Keep request context through retries without logging URLs, session IDs
// or error text. Only fixed labels from this fixture enter the report.
type uploadLabError struct {
	layer string
	cause error
}

func (e *uploadLabError) Error() string { return e.layer }
func (e *uploadLabError) Unwrap() error { return e.cause }

type uploadLabTransport struct{ http.RoundTripper }

func (t uploadLabTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := t.RoundTripper.RoundTrip(r)
	if err != nil {
		layer := "transport"
		switch r.Method {
		case "HEAD":
			layer = "open"
		case "PUT":
			layer = "upload"
			if r.ContentLength == 0 {
				layer = "upload_eof"
			}
		case "GET":
			layer = "download_headers"
		case "POST":
			layer = "credit"
		case "DELETE":
			layer = "delete"
		}
		return res, &uploadLabError{layer, err}
	}
	if r.Method == "GET" {
		res.Body = uploadLabBody{res.Body}
	}
	return res, nil
}

type uploadLabBody struct{ io.ReadCloser }

func (b uploadLabBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	// Preserve the EOF sentinel for io.ReadFull and io.ReadAll.
	if err != nil && err != io.EOF {
		err = &uploadLabError{"download_body", err}
	}
	return n, err
}

func uploadLabCategory(err error) string {
	var network net.Error
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return "deadline"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &network):
		if network.Timeout() {
			return "deadline"
		}
		return "network"
	case errors.Is(err, net.ErrClosed), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF), errors.Is(err, io.ErrClosedPipe):
		return "network"
	default:
		return "unknown"
	}
}

func (e *uploadLabEndpoint) failure(c *exchange.Client, err error, challenge, sum, empty []byte) string {
	check := func(offset int, want []byte) string {
		if e.n < offset+32 {
			return "missing"
		}
		if !bytes.Equal(e.receipt[offset:offset+32], want) {
			return "invalid"
		}
		return "ok"
	}
	token, upload, download := check(0, challenge), check(32, sum), check(64, empty)
	layer := "exchange"
	var failure *uploadLabError
	switch {
	case errors.As(err, &failure):
		// Align cause and layer when the exchange joins multiple attempts.
		layer, err = failure.layer, failure.cause
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		// A framed GET ended without the closing frame.
		layer = "download_body"
	case errors.Is(err, io.ErrShortBuffer):
		layer = "receipt"
	case err != nil:
		// No transport error was reported, e.g. a protocol rejection.
	case !c.Streaming():
		layer = "negotiation"
	case !e.closed || !e.sentEOF || !e.gotEOF || e.src.Len() != 0:
		layer = "closure"
	case e.n != len(e.receipt) || token != "ok" || upload != "ok" || download != "ok":
		layer = "receipt"
	default:
		return ""
	}
	frame, local, credit, beats := c.DownloadTimings()
	return fmt.Sprintf("layer=%s cause=%s streaming=%t src_remaining=%d src_eof=%t dst_eof=%t closed=%t receipt_bytes=%d challenge=%s upload_digest=%s download_digest=%s "+
		"stalls=%d frame_timeouts=%d replay_timeouts=%d max_frame_ms=%d max_write_ms=%d max_credit_ms=%d heartbeats=%d",
		layer, uploadLabCategory(err), c.Streaming(), e.src.Len(), e.sentEOF, e.gotEOF, e.closed, e.n, token, upload, download,
		c.Stalls(), c.FrameTimeouts(), c.ReplayTimeouts(), frame, local, credit, beats)
}

// TestLabUpload uses only the isolated packet-lab profile. Both logical
// paths share one physical transport, including retries and warmup.
func TestLabUpload(t *testing.T) {
	file := os.Getenv("CONTINUITY_UPLOAD_LAB")
	if file == "" {
		t.Skip("requires isolated packet-lab")
	}
	mode := os.Getenv("CONTINUITY_UPLOAD_PATH")
	var index int
	switch mode {
	case "h3":
	case "h2":
		index = 1
	default:
		t.Fatal("CONTINUITY_UPLOAD_PATH must be h2 or h3")
	}
	batch := os.Getenv("CONTINUITY_UPLOAD_BATCH")
	if batch != "" && batch != "1" {
		t.Fatal("set CONTINUITY_UPLOAD_BATCH=1 or leave unset")
	}
	var cfg struct {
		Identity, Remote, Interface string
		Peer                        string `json:"server_certificate"`
	}
	raw, err := os.ReadFile(file)
	if err != nil || json.Unmarshal(raw, &cfg) != nil || cfg.Interface == "" {
		t.Fatal("bad profile")
	}
	tlsCfg, _, err := identity.Load(cfg.Identity, []string{cfg.Peer}, false)
	if err != nil {
		t.Fatal("missing identity or pin")
	}
	d := new(net.Dialer)
	if BindDevice(d, cfg.Interface) != nil {
		t.Fatal("interface unavailable")
	}
	pool, err := NewPool(t.Context(), tlsCfg, d, cfg.Remote, cfg.Remote, "")
	if err != nil {
		t.Fatal("pool setup failed")
	}
	defer pool.Close()
	path := pool.paths[0][index]
	path.Transport = uploadLabTransport{path.Transport}

	run := func(round, count, size int) {
		var workers sync.WaitGroup
		gate := make(chan struct{})
		for i := range count {
			data := make([]byte, 40+size)
			rand.Read(data[:32])
			binary.BigEndian.PutUint32(data[32:36], uint32(size))
			rand.Read(data[40:])
			sum, empty := sha256.Sum256(data[40:]), sha256.Sum256(nil)
			ep := &uploadLabEndpoint{src: bytes.NewReader(data)}
			c := exchange.NewClient([2]exchange.Path{path, path}, 12*time.Second)
			c.History = &pool.history
			c.TraceDownload = true
			c.Stall = 4 * time.Second
			workers.Go(func() {
				<-gate
				ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
				defer cancel()
				start := time.Now()
				// This synthetic target terminates inside tools/packet-lab.
				err := c.Connect(ctx, ep, "1.1.1.1:8443", nil)
				elapsed := time.Since(start)
				_, retries := c.Counts()
				queue := ""
				if q, ok := any(c).(interface{ UploadQueueWait() int64 }); ok {
					queue = fmt.Sprintf(" peak_queue_ms=%d", q.UploadQueueWait())
				}
				t.Logf("mode=%s round=%d client=%d bytes=%d elapsed_ms=%d retries=%d%s", mode, round, i+1, size, elapsed.Milliseconds(), retries, queue)
				if failure := ep.failure(c, err, data[:32], sum[:], empty[:]); failure != "" {
					t.Errorf("round=%d client=%d incomplete exchange %s", round, i+1, failure)
				}
			})
		}
		start := time.Now()
		close(gate)
		workers.Wait()
		if count > 1 {
			t.Logf("mode=%s batch=%d bytes=%d batch_elapsed_ms=%d", mode, count, size*count, time.Since(start).Milliseconds())
		}
		if t.Failed() {
			t.FailNow()
		}
	}
	run(0, 1, 0)
	if batch == "1" {
		run(1, 3, 128<<10)
		return
	}
	run(1, 1, 256<<10)
	run(2, 1, 256<<10)
}

func TestUploadLabDiagnostics(t *testing.T) {
	private := errors.New("private 192.0.2.42")
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, "none"},
		{fmt.Errorf("private: %w", context.DeadlineExceeded), "deadline"},
		{&net.OpError{Op: "private", Err: os.ErrDeadlineExceeded}, "deadline"},
		{errors.Join(private, context.Canceled), "canceled"},
		{&net.OpError{Op: "private", Err: private}, "network"},
		{io.ErrUnexpectedEOF, "network"},
		{private, "unknown"},
	} {
		if got := uploadLabCategory(tc.err); got != tc.want {
			t.Errorf("got %s, want %s", got, tc.want)
		}
	}
	c := exchange.NewClient([2]exchange.Path{}, time.Second)
	secret := bytes.Repeat([]byte("private!"), 4)
	ep := &uploadLabEndpoint{src: bytes.NewReader(nil), sentEOF: true, closed: true}
	ep.Write(secret)
	ep.Write(make([]byte, 32))
	tr := uploadLabTransport{disabledPath{}}
	for _, tc := range []struct {
		method string
		size   int64
		layer  string
	}{
		{"HEAD", 0, "open"},
		{"PUT", 1, "upload"},
		{"PUT", 0, "upload_eof"},
		{"GET", 0, "download_headers"},
		{"POST", 0, "credit"},
		{"DELETE", 0, "delete"},
		{"private", 0, "transport"},
	} {
		_, err := tr.RoundTrip(&http.Request{Method: tc.method, ContentLength: tc.size})
		line := ep.failure(c, errors.Join(err, context.DeadlineExceeded), secret, secret, secret)
		if !errors.Is(err, io.ErrClosedPipe) || !strings.Contains(line, "layer="+tc.layer+" cause=network ") {
			t.Errorf("incorrect error for %s", tc.layer)
		}
	}
	body := uploadLabBody{io.NopCloser(bytes.NewReader(nil))}
	if _, err := body.Read(make([]byte, 1)); err != io.EOF {
		t.Error("body changed EOF sentinel")
	}
	line := ep.failure(c, &uploadLabError{"download_body", private}, secret, secret, secret)
	for _, field := range []string{
		"layer=download_body cause=unknown",
		"src_eof=true dst_eof=false closed=true",
		"receipt_bytes=64 challenge=ok upload_digest=invalid download_digest=missing",
	} {
		if !strings.Contains(line, field) {
			t.Errorf("missing %s", field)
		}
	}
	if strings.Contains(line, "private") || strings.Contains(line, "192.0.2") {
		t.Fatal("leaked raw diagnostics")
	}
}
