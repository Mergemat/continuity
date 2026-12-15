package link

import (
	"bytes"
	"context"
	"crypto/rand"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"continuity.local/continuity/exchange"
	"continuity.local/continuity/internal/identity"
)

type fixtureEndpoint struct {
	*bytes.Reader
	dst bytes.Buffer
}

func (p *fixtureEndpoint) Write(b []byte) (int, error) { return p.dst.Write(b) }
func (*fixtureEndpoint) CloseWrite() error             { return nil }
func (*fixtureEndpoint) Close() error                  { return nil }

// Flush an incomplete page in small pieces. The connection stays alive,
// so a plain silence timeout would never fire before the test deadline.
type slowPage struct {
	http.ResponseWriter
	ctx    context.Context
	sent   int
	writes *atomic.Int32
}

func (w *slowPage) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *slowPage) Write(b []byte) (int, error) {
	if w.sent < 256<<10 || len(b) < 128 {
		n, err := w.ResponseWriter.Write(b)
		w.sent += n - 4
		return n, err
	}
	ctl := http.NewResponseController(w.ResponseWriter)
	for i := range b {
		if _, err := w.ResponseWriter.Write(b[i : i+1]); err != nil {
			return i, err
		}
		if err := ctl.Flush(); err != nil {
			return i + 1, err
		}
		w.writes.Add(1)
		select {
		case <-w.ctx.Done():
			return i + 1, w.ctx.Err()
		case <-time.After(35 * time.Millisecond):
		}
	}
	return len(b), nil
}

func TestLivePartialFrame(t *testing.T) {
	for _, primary := range []int{3, 2} {
		t.Run("h"+strconv.Itoa(primary), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
			defer cancel()
			dir := t.TempDir()
			a, b := filepath.Join(dir, "gateway"), filepath.Join(dir, "client")
			for _, id := range []string{a, b} {
				if err := identity.Generate(id, "127.0.0.1"); err != nil {
					t.Fatal(err)
				}
			}
			server, _, err := identity.Load(a, []string{b + ".pem"}, true)
			if err != nil {
				t.Fatal(err)
			}
			device, _, err := identity.Load(b, []string{a + ".pem"}, false)
			if err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			bindings := Bindings{{TCP: ln, UDP: udp}}
			pool, err := NewPool(ctx, device, new(net.Dialer), udp.LocalAddr().String(), ln.Addr().String(), "")
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			data := make([]byte, 2<<20+71)
			rand.Read(data)
			origin := &fixtureEndpoint{Reader: bytes.NewReader(data)}
			session := exchange.NewSession(ctx, origin)
			defer session.Close()
			first := make(chan struct{})
			var cursor atomic.Int64
			var writes, gets atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodHead && r.ProtoMajor != primary {
					select {
					case <-first:
					case <-ctx.Done():
						return
					}
				}
				if r.Method == http.MethodGet {
					if gets.Add(1) == 1 {
						close(first)
						w = &slowPage{ResponseWriter: w, ctx: r.Context(), writes: &writes}
					} else if r.ProtoMajor != primary {
						_, raw, _ := strings.Cut(r.URL.Path, "/flow/")
						n, _ := strconv.ParseInt(raw, 10, 64)
						cursor.Store(n)
					}
				}
				session.ServeHTTP(w, r)
			})
			done := make(chan error, 1)
			go func() { done <- bindings.Serve(ctx, server, handler, nil) }()
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Error(err)
				}
			}()
			c := pool.Client(3 * time.Second)
			c.Stall = 350 * time.Millisecond
			c.TraceDownload = true
			upload := []byte("exactly once")
			app := &fixtureEndpoint{Reader: bytes.NewReader(upload)}
			start := time.Now()
			if err := c.Run(ctx, app); err != nil {
				t.Fatal(err, pool.Stats(c))
			}
			elapsed := time.Since(start)
			stats := pool.Stats(c)
			t.Logf("elapsed=%v fragments=%d cursor=%d %v", elapsed, writes.Load(), cursor.Load(), stats)
			if !bytes.Equal(app.dst.Bytes(), data) || !bytes.Equal(origin.dst.Bytes(), upload) {
				t.Fatal("payload mismatch")
			}
			if stats["maxFrameReadMs"].(int64) < 340 || gets.Load() != 2 || cursor.Load() != 256<<10 || writes.Load() < 3 || c.Stalls() != 1 || stats["frameTimeouts"] != uint64(1) || elapsed > 3*time.Second {
				t.Fatal("unexpected recovery")
			}
		})
	}
}
