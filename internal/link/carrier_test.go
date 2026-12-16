package link

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
)

// Same authenticated gateway on two listeners so a test can drain the
// new connection with GOAWAY while leaving the original one intact.
func TestCarrierStandby(t *testing.T) {
	for _, mode := range []string{"healthy", "silent", "mixed", "refused", "wrong pin", "reset", "rejected", "missing grant", "withdrawn", "cancel", "goaway", "shutdown", "expired", "cursor", "cursor rejected", "cursor missing", "cursor expired", "cursor close", "cursor interrupted", "cursor refused"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			device, gateway := wireIdentity(t), wireIdentity(t)
			server, _, err := identity.Load(gateway, []string{device + ".pem"}, true)
			if err != nil {
				t.Fatal(err)
			}
			client, _, err := identity.Load(device, []string{gateway + ".pem"}, false)
			if err != nil {
				t.Fatal(err)
			}
			var dials, heads atomic.Int32
			held, release := make(chan struct{}), make(chan struct{})
			resume := sync.OnceFunc(func() { close(release) })
			serve := func(name string) *httptest.Server {
				s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.ProtoMajor != 2 || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.DidResume || len(r.TLS.VerifiedChains) == 0 {
						t.Error("unverified request")
					}
					w.Header().Set("Socket", name)
					if r.Method == "HEAD" {
						heads.Add(1)
						if name == "new" {
							switch mode {
							case "reset":
								panic(http.ErrAbortHandler)
							case "rejected":
								w.WriteHeader(403)
								return
							}
						}
					}
					if r.URL.Path == "/id/flow/32" && name == "new" {
						if mode == "cursor rejected" {
							w.WriteHeader(403)
							return
						}
						if mode != "cursor missing" {
							w.Header().Set("Cursor", "ready")
						}
						if mode != "cursor close" && mode != "cursor interrupted" {
							w.WriteHeader(200)
							w.(http.Flusher).Flush()
						}
						close(held)
						select {
						case <-release:
							io.WriteString(w, "tail")
						case <-r.Context().Done():
						}
						return
					}
					if r.URL.Path == "/hold" {
						close(held)
						select {
						case <-release:
						case <-r.Context().Done():
							return
						}
					}
					w.WriteHeader(200)
				}))
				s.EnableHTTP2 = true
				s.TLS = server.Clone()
				if name == "new" && mode == "wrong pin" {
					other, _, err := identity.Load(wireIdentity(t), []string{device + ".pem"}, true)
					if err != nil {
						t.Fatal(err)
					}
					s.TLS = other
				}
				s.TLS.NextProtos = []string{"h2"}
				s.StartTLS()
				return s
			}
			old, fresh := serve("old"), serve("new")
			defer old.Close()
			defer fresh.Close()
			defer resume()
			if mode == "wrong pin" {
				// Trust the chain and hostname so only the gateway pin
				// distinguishes this listener from the authorized server.
				client.RootCAs.AddCert(fresh.Certificate())
			}
			addr := old.Listener.Addr().String()
			p, err := NewPool(ctx, client, new(net.Dialer), addr, addr, "")
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			c := p.carriers[0]
			dial := c.DialContext
			c.DialContext = func(ctx context.Context, network, target string) (net.Conn, error) {
				if target != addr {
					t.Error("unexpected dial")
				}
				if dials.Add(1) > 1 {
					if mode == "refused" || mode == "cursor refused" {
						return nil, net.ErrClosed
					}
					target = fresh.Listener.Addr().String()
				}
				return dial(ctx, network, target)
			}
			send := func(tr http.RoundTripper, method, path, want string, code int) {
				req, _ := http.NewRequestWithContext(ctx, method, old.URL+path, nil)
				if mode == "missing grant" && method == "HEAD" {
					req.Header.Set("Exchange-Target", "example.invalid:443")
				}
				res, err := tr.RoundTrip(req)
				if err != nil {
					t.Error(err)
					return
				}
				defer res.Body.Close()
				if res.StatusCode != code || res.Header.Get("Socket") != want {
					t.Errorf("%s %s got %s %d, want %s %d", method, path, res.Header.Get("Socket"), res.StatusCode, want, code)
				}
			}
			original := c.next()
			send(original, "GET", "/start", "old", 200)
			if strings.HasPrefix(mode, "cursor") {
				current, other := original.(*direct), c.next()
				current.SlowCarrier()
				if current.WithdrawResume() {
					t.Fatal("withdrawn before use")
				}
				// Ordinary reads and credits cannot open the spare.
				send(current, "GET", "/overlap", "old", 200)
				send(current, "POST", "/id/flow/31", "old", 200)
				if dials.Load() != 1 {
					t.Fatal("speculative carrier")
				}
				if mode == "cursor expired" {
					current.recovery.Load().until = time.Now().Add(-time.Second)
				}
				req, _ := http.NewRequestWithContext(ctx, "GET", old.URL+"/id/flow/32", nil)
				valid := func(r *http.Response) bool { return r.Header.Get("Cursor") == "ready" }
				if mode == "cursor interrupted" {
					watch, stop := context.WithCancel(ctx)
					defer stop()
					done := make(chan error, 1)
					go func() { _, err := current.ResumeFlow(req.WithContext(watch), valid); done <- err }()
					select {
					case <-held:
					case <-ctx.Done():
						t.Fatal("no cursor request")
					}
					stop()
					if !errors.Is(<-done, context.Canceled) || !current.WithdrawResume() || current.WithdrawResume() {
						t.Fatal("lost interrupted request or repeated withdrawal")
					}
					send(current, "GET", "/id/flow/32", "old", 200)
					if dials.Load() != 2 {
						t.Fatal("unexpected standby dial")
					}
					return
				}
				if mode == "cursor close" {
					done := make(chan error, 1)
					go func() { _, err := current.ResumeFlow(req, valid); done <- err }()
					select {
					case <-held:
					case <-ctx.Done():
						t.Fatal("no resume")
					}
					p.Close()
					if !errors.Is(<-done, net.ErrClosed) || dials.Load() != 2 || current.WithdrawResume() {
						t.Fatal("retry outlived shutdown")
					}
					return
				}
				res, err := current.ResumeFlow(req, valid)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				resume()
				if mode == "cursor" {
					b, e := io.ReadAll(res.Body)
					if string(b) != "tail" || e != nil {
						t.Fatalf("lost live response %q: %v", b, e)
					}
					send(current, "PUT", "/end", "new", 200)
					if !current.WithdrawResume() || current.WithdrawResume() {
						t.Fatal("withdrawal must be one-shot")
					}
					send(current, "GET", "/id/flow/36", "old", 200)
				} else {
					if mode == "cursor rejected" && res.StatusCode != 403 {
						t.Fatal("replayed rejection")
					}
					if mode == "cursor refused" && res.Header.Get("Socket") != "old" {
						t.Fatal("did not use original")
					}
					if current.recovery.Load().selected.Load() != nil || c.fresh != nil {
						t.Fatal("unverified carrier")
					}
					if current.WithdrawResume() {
						t.Fatal("withdrew failed qualification")
					}
					send(current, "PUT", "/end", "old", 200)
				}
				send(other, "DELETE", "/other", "old", 200)
				want := int32(2)
				if mode == "cursor expired" {
					want = 1
				}
				if dials.Load() != want || heads.Load() != 0 {
					t.Fatalf("dials %d, heads %d", dials.Load(), heads.Load())
				}
				return
			}
			c.SlowCarrier()
			if dials.Load() != 1 {
				t.Fatal("speculative dial")
			}
			standby := func(healthy bool) *relief {
				tr := c.next().(*relief)
				done := make(chan bool, 1)
				if mode == "withdrawn" {
					close(done)
				} else if mode != "silent" {
					done <- healthy
				}
				tr.WaitForPrefix(done)
				return tr
			}
			tr := standby(mode == "healthy")

			if mode == "mixed" {
				// A ClientConn normally ignores the URL when routing.
				// Reject an unexpected authority before reserving a slot.
				for _, field := range []string{"host", "url", "scheme"} {
					req, _ := http.NewRequestWithContext(ctx, "HEAD", old.URL+"/wrong", nil)
					switch field {
					case "host":
						req.Host = "other.invalid:443"
					case "url":
						req.URL.Host = "other.invalid:443"
					case "scheme":
						req.URL.Scheme = "http"
					}
					if _, err := tr.RoundTrip(req); err == nil || heads.Load() != 0 || dials.Load() != 1 {
						t.Fatalf("sent a request with invalid %s", field)
					}
				}
			}
			if mode == "cancel" {
				call, stop := context.WithCancel(ctx)
				defer stop()
				req, _ := http.NewRequestWithContext(call, "HEAD", old.URL+"/hold", nil)
				result := make(chan error, 1)
				go func() { _, err := tr.RoundTrip(req); result <- err }()
				select {
				case <-held:
				case <-ctx.Done():
					t.Fatal("missing head")
				}
				stop()
				if !errors.Is(<-result, context.Canceled) || heads.Load() != 1 {
					t.Fatal("retried cancellation")
				}
				return
			}
			if mode == "withdrawn" {
				req, _ := http.NewRequestWithContext(ctx, "HEAD", old.URL+"/id", nil)
				if _, err := tr.RoundTrip(req); !errors.Is(err, context.Canceled) || heads.Load() != 0 || dials.Load() != 1 {
					t.Fatal("opened a withdrawn standby")
				}
				return
			}
			if mode == "rejected" || mode == "missing grant" {
				code := 403
				if mode == "missing grant" {
					code = 200
				}
				send(tr, "HEAD", "/id", "new", code)
				if heads.Load() != 1 || tr.selected.Load() != nil || c.fresh != nil {
					t.Fatal("accepted rejection")
				}
				return
			}
			if mode == "expired" {
				c.mu.Lock()
				c.until = time.Now().Add(-time.Second)
				c.mu.Unlock()
			}
			want := "new"
			if mode == "expired" || mode == "healthy" || mode == "reset" || mode == "refused" || mode == "wrong pin" {
				want = "old"
			}
			send(c.next(), "POST", "/unchanged", "old", 200)
			send(tr, "HEAD", "/id", want, 200)
			n := int32(1)
			if mode == "reset" {
				n = 2
			}
			if heads.Load() != n {
				t.Fatal("unexpected number of opening attempts")
			}
			if mode == "mixed" {
				var wg sync.WaitGroup
				for i := range 12 {
					wg.Go(func() {
						healthy := i%2 == 0
						other := standby(healthy)
						socket := "new"
						if healthy {
							socket = "old"
						}
						send(other, "HEAD", "/other", socket, 200)
						send(other, "GET", "/other/flow", socket, 200)
					})
				}
				wg.Wait()
			}
			if mode == "goaway" {
				if err := fresh.Config.Shutdown(ctx); err != nil {
					t.Fatal(err)
				}
				cc := tr.selected.Load()
				for cc.Err() == nil && ctx.Err() == nil {
					time.Sleep(time.Millisecond)
				}
				want = "old"
			}
			if mode == "shutdown" {
				done := make(chan struct{})
				go func() { defer close(done); send(tr, "GET", "/hold", "new", 200) }()
				select {
				case <-held:
				case <-ctx.Done():
					t.Fatal("missing request")
				}
				p.Close()
				resume()
				<-done
				return
			}
			c.mu.Lock()
			c.until = time.Now().Add(-time.Second)
			c.mu.Unlock()
			send(tr, "GET", "/id/flow", want, 200)
			send(c.next(), "POST", "/late", "old", 200)
			expected := int32(2)
			if mode == "healthy" || mode == "expired" {
				expected = 1
			}
			if dials.Load() != expected {
				t.Fatal("unexpected extra connection", dials.Load())
			}
		})
	}
}
