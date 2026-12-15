package link

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"continuity.local/continuity/exchange"
	"continuity.local/continuity/internal/identity"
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
				if err != nil || !c.Streaming() || !ep.closed || !ep.sentEOF || !ep.gotEOF || ep.src.Len() != 0 || ep.n != len(ep.receipt) {
					t.Errorf("round=%d client=%d incomplete exchange", round, i+1)
					return
				}
				if !bytes.Equal(ep.receipt[:32], data[:32]) || !bytes.Equal(ep.receipt[32:64], sum[:]) || !bytes.Equal(ep.receipt[64:], empty[:]) {
					t.Errorf("round=%d client=%d invalid challenge or content digest", round, i+1)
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
