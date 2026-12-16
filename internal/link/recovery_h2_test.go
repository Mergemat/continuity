package link

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
	"golang.org/x/net/http2"
)

func TestManagedHTTP2RecoveryPool(t *testing.T) {
	const address = "127.0.0.1:8443"
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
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
	server.NextProtos = []string{"h2"}
	var dials, requests atomic.Int32
	var serving sync.WaitGroup
	dial := func(_ context.Context, _, host string) (net.Conn, error) {
		if host != address {
			return nil, errors.New("unexpected authority")
		}
		id := dials.Add(1)
		a, b := net.Pipe()
		deadline, _ := ctx.Deadline()
		b.SetDeadline(deadline)
		serving.Go(func() {
			defer b.Close()
			conn := tls.Server(b, server)
			if err := conn.HandshakeContext(ctx); err != nil {
				t.Error(err)
				return
			}
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.TLS.Version != tls.VersionTLS13 || r.ProtoMajor != 2 || r.Host != address {
					t.Error("unverified recovery")
				}
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Error(err)
				}
				requests.Add(1)
				w.Header().Set("Socket", strconv.Itoa(int(id)))
				w.WriteHeader(204)
			})
			new(http2.Server).ServeConn(conn, &http2.ServeConnOpts{Context: ctx, Handler: handler})
		})
		return a, nil
	}
	primary := &http.Transport{TLSClientConfig: client, Protocols: http2Only(), DialContext: dial,
		HTTP2: &http.HTTP2Config{PingTimeout: 3 * time.Second}, IdleConnTimeout: 90 * time.Second}
	c := &carrier{Transport: primary, address: address}
	defer c.close()
	pool := new(Pool)
	pool.carriers[0] = c
	life, retire := context.WithCancel(ctx)
	defer retire()
	pool.BindLifetime(life)
	p, q := c.next().(*direct), c.next().(*direct)
	send := func(d *direct, method, body, want string) {
		r, _ := http.NewRequestWithContext(ctx, method, "https://"+address+"/id", strings.NewReader(body))
		res, err := d.RoundTrip(r)
		if err != nil {
			t.Error(err)
			return
		}
		defer res.Body.Close()
		if res.Header.Get("Socket") != want || res.ProtoMajor != 2 || res.TLS == nil || len(res.TLS.VerifiedChains) == 0 {
			t.Errorf("%s on socket %q, want %q", method, res.Header.Get("Socket"), want)
		}
	}
	send(p, "HEAD", "", "1")
	p.UseRecoveryConn()
	bad, _ := http.NewRequestWithContext(ctx, "GET", "https://other.invalid/id", nil)
	if _, err := p.RoundTrip(bad); err == nil || c.bounded != nil || dials.Load() != 1 {
		t.Fatal("recovery not lazy or changed authority")
	}
	var batch sync.WaitGroup
	for range 8 {
		batch.Go(func() { send(p, "GET", "", "2") })
	}
	batch.Wait()
	send(q, "HEAD", "", "1")
	q.UseRecoveryConn()
	send(q, "PUT", "part", "2")
	send(q, "POST", "", "2")
	send(q, "PUT", strings.Repeat("x", 32<<10), "1")
	if dials.Load() != 2 || requests.Load() != 13 || c.bounded == nil || c.bounded.MaxConnsPerHost != 1 ||
		c.bounded.HTTP2.MaxReceiveBufferPerConnection != 128<<10 || c.bounded.HTTP2.MaxReceiveBufferPerStream != 64<<10 ||
		c.bounded.HTTP2.PingTimeout != 3*time.Second || primary.HTTP2.MaxReceiveBufferPerStream != 0 || primary.MaxConnsPerHost != 0 {
		t.Fatalf("dials=%d requests=%d", dials.Load(), requests.Load())
	}
	c.close()
	closed, _ := http.NewRequestWithContext(ctx, "GET", "https://"+address+"/id", nil)
	if _, err := p.RoundTrip(closed); !errors.Is(err, net.ErrClosed) || dials.Load() != 2 {
		t.Fatal("closed carrier redialed")
	}
	retire()
	if _, err := c.bounded.DialContext(ctx, "tcp", address); !errors.Is(err, net.ErrClosed) || dials.Load() != 2 {
		t.Fatal("retired binding redialed")
	}
	serving.Wait()
}
