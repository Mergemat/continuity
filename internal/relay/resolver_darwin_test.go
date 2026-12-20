package relay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
	"golang.org/x/net/dns/dnsmessage"
)

func TestNativeDNS(t *testing.T) {
	t.Run("exchange", func(t *testing.T) { testNativeDNS(t, false) })
	t.Run("session", func(t *testing.T) { testNativeDNS(t, true) })
}
func testNativeDNS(t *testing.T, single bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	dir := t.TempDir()
	client, server, upstream := filepath.Join(dir, "device"), filepath.Join(dir, "gateway"), filepath.Join(dir, "resolver")
	const ip = "9.9.9.9"
	for _, id := range []string{client, server, upstream} {
		if err := identity.Generate(id, "127.0.0.1,"+ip); err != nil {
			t.Fatal(err)
		}
	}
	cert, err := tls.LoadX509KeyPair(upstream+".pem", upstream+".key")
	if err != nil {
		t.Fatal(err)
	}
	var queries, opens atomic.Int32
	upstreamTLS := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/dns-query" || r.Header.Get("Content-Type") != dnsType || r.TLS == nil {
			t.Error("invalid DNS transport")
			return
		}
		queries.Add(1)
		b, err := io.ReadAll(r.Body)
		var msg dnsmessage.Message
		if err != nil || msg.Unpack(b) != nil {
			t.Error("invalid DNS message")
			return
		}
		msg.Response = true
		q := msg.Questions[0]
		count := 1
		switch msg.ID {
		case 2:
			msg.ID++
		case 3:
			msg.Questions[0].Type = dnsmessage.TypeAAAA
		case 4, 5:
			count = 40
		case 6:
			http.Redirect(w, r, "https://example.invalid/wrong", 302)
			return
		}
		for range count {
			msg.Answers = append(msg.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 10}}})
		}
		b, err = msg.Pack()
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", dnsType)
		w.Write(b)
	}))
	upstreamTLS.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	upstreamTLS.EnableHTTP2 = true
	upstreamTLS.StartTLS()
	defer upstreamTLS.Close()
	cfg, pins, err := identity.Load(server, []string{client + ".pem"}, true)
	if err != nil {
		t.Fatal(err)
	}
	policy := Policy{Web: single, Limit: 8, Dial: func(ctx context.Context, target string) (exchange.Endpoint, error) {
		if target != ip+":443" {
			return nil, ErrDenied
		}
		opens.Add(1)
		return dialTCP(ctx, upstreamTLS.Listener.Addr().String())
	}}
	gateway := NewGateway(ctx, map[identity.Pin]Policy{pins[0]: policy})
	defer gateway.Close()
	ln, pc := pairedListener(t)
	defer pc.Close()
	serving := make(chan error, 1)
	go func() { serving <- (link.Bindings{{TCP: ln, UDP: pc}}).Serve(ctx, cfg, gateway, nil) }()
	defer func() {
		cancel()
		if err := <-serving; err != nil {
			t.Error(err)
		}
	}()
	n, err := NewNative(ctx, NativeConfig{Session: single, ClientConfig: ClientConfig{Identity: client, ServerCertificate: server + ".pem", Interface: "lo0", Remote: ln.Addr().String()}, DNSHTTPSIP: ip})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	roots := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(leaf)
	n.dns.transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	for _, dst := range []string{"127.0.0.1:53", "192.0.2.54:53", "1.1.1.1:53", "192.0.2.53:443", "192.168.1.5:80", "[::ffff:1.1.1.1]:443", "1.1.1.1:25"} {
		if n.Allow(netip.MustParseAddrPort(dst), false) || n.Allow(netip.MustParseAddrPort(dst), true) {
			t.Fatalf("permitted %s", dst)
		}
	}
	if !n.Allow(dns4, true) || !n.Allow(dns6, false) {
		t.Fatal("virtual resolver unavailable")
	}
	if (&Native{}).Allow(dns4, true) {
		t.Fatal("implicit resolver enabled")
	}
	for _, id := range []uint16{1, 2, 3, 4, 5, 6, 7} {
		if id == 7 {
			n.dns.close()
		}
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("echo.test."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}}}
		raw, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		var a dnsmessage.Message
		if id == 5 {
			app, tunnel := net.Pipe()
			app.SetDeadline(time.Now().Add(4 * time.Second))
			done := make(chan struct{})
			go func() { defer close(done); defer tunnel.Close(); n.TCP(ctx, pipe{tunnel}, dns6) }()
			if _, err = app.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(raw))), raw...)); err != nil {
				t.Fatal(err)
			}
			var size [2]byte
			if _, err = io.ReadFull(app, size[:]); err != nil {
				t.Fatal(err)
			}
			raw = make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err = io.ReadFull(app, raw); err != nil {
				t.Fatal(err)
			}
			app.Close()
			<-done
		} else {
			app, tunnel := net.Pipe()
			app.SetDeadline(time.Now().Add(4 * time.Second))
			done := make(chan struct{})
			go func() { defer close(done); defer tunnel.Close(); n.UDP(ctx, tunnel, dns4) }()
			if _, err = app.Write(raw); err != nil {
				t.Fatal(err)
			}
			raw = make([]byte, 2048)
			l, err := app.Read(raw)
			if err != nil {
				t.Fatal(err)
			}
			raw = raw[:l]
			app.Close()
			<-done
		}
		if err := a.Unpack(raw); err != nil || a.ID != q.ID || !a.Response || len(a.Questions) != 1 || a.Questions[0] != q.Questions[0] {
			t.Fatalf("bad response for %d: %v", id, err)
		}
		switch id {
		case 1:
			if len(a.Answers) != 1 {
				t.Fatal("no reply")
			}
		case 4:
			if !a.Truncated || len(a.Answers) != 0 {
				t.Fatal("oversized UDP")
			}
		case 5:
			if a.Truncated || len(a.Answers) != 40 {
				t.Fatal("TCP fallback lost records")
			}
		default:
			if a.RCode != dnsmessage.RCodeServerFailure || len(a.Answers) > 0 {
				t.Fatal("accepted invalid reply", id)
			}
		}
	}
	if queries.Load() != 6 || opens.Load() != 1 {
		t.Fatalf("got %d queries over %d connections", queries.Load(), opens.Load())
	}
}
