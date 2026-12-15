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

	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/identity"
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
	for _, tc := range []struct {
		primary int
		hedge   bool
		faults  int32
	}{{3, false, 1}, {2, false, 1}, {3, true, 1}, {2, true, 1}, {3, true, 3}, {2, true, 3}} {
		primary := tc.primary
		name := "h" + strconv.Itoa(primary)
		if tc.hedge {
			name += "-hedge"
		}
		if tc.faults > 1 {
			name += "-repeat"
		}
		t.Run(name, func(t *testing.T) {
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
					n := gets.Add(1)
					if n == 1 {
						close(first)
					}
					_, raw, _ := strings.Cut(r.URL.Path, "/flow/")
					offset, err := strconv.ParseInt(raw, 10, 64)
					if err != nil || offset != int64(n-1)*(256<<10) || (r.ProtoMajor == primary) != (n%2 == 1) {
						t.Errorf("GET %d on HTTP/%d at offset %d", n, r.ProtoMajor, offset)
					}
					cursor.Store(offset)
					if n <= tc.faults {
						w = &slowPage{ResponseWriter: w, ctx: r.Context(), writes: &writes}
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
			c.HedgeFrames = tc.hedge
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
			if tc.hedge {
				minWait := int64(170)
				if tc.faults > 1 {
					minWait = 85
				}
				if stats["hedgeWins"] != uint64(tc.faults) || stats["frameHedges"] != uint64(tc.faults) || stats["hedgeWaitMs"].(int64) < minWait || c.Stalls() != uint64(0) || stats["retries"] != uint64(0) || c.FrameTimeouts() != uint64(0) {
					t.Fatal("reserve did not win")
				}
			} else if stats["maxFrameReadMs"].(int64) < 340 || c.Stalls() != 1 || stats["frameTimeouts"] != uint64(1) {
				t.Fatal("missed stall deadline")
			}
			if gets.Load() != tc.faults+1 || cursor.Load() != int64(tc.faults)*(256<<10) || writes.Load() < 3*tc.faults || elapsed > 3*time.Second {
				t.Fatal("unexpected recovery")
			}
		})
	}
}
