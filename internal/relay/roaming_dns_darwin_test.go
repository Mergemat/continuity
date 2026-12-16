package relay

import (
	"bytes"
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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
	"golang.org/x/net/dns/dnsmessage"
)

// All physical sockets are loopback. The two server certificates have
// matching IP SANs, but each layer trusts only its intended peer.
func TestRoamingDNS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	dev, err := net.InterfaceByName("lo0")
	if err != nil || dev.Flags&net.FlagLoopback == 0 {
		t.Skip("loopback unavailable")
	}
	const ip = "9.9.9.9"
	dir := t.TempDir()
	device, server, upstream := filepath.Join(dir, "device"), filepath.Join(dir, "gateway"), filepath.Join(dir, "dns")
	for _, id := range []string{device, server, upstream} {
		if err := identity.Generate(id, "127.0.0.1,"+ip); err != nil {
			t.Fatal(err)
		}
	}
	cfg, pins, err := identity.Load(server, []string{device + ".pem"}, true)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(upstream+".pem", upstream+".key")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(leaf)
	var wrongGateway, wrongDNS atomic.Bool
	good := cfg.Certificates[0]
	cfg.Certificates = nil
	cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if wrongGateway.Load() {
			return &cert, nil
		}
		return &good, nil
	}

	q := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("roam.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	raw, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var opens atomic.Int32
	var seen [12]atomic.Int32
	waiting, release := make(chan struct{}, 2), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	dns := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if r.ProtoMajor != 2 || r.TLS == nil || r.Method != "POST" || r.Host != ip+":443" || r.URL.Path != "/dns-query" || r.Header.Get("Content-Type") != dnsType || err != nil || len(b) != len(raw) || !bytes.Equal(b[2:], raw[2:]) {
			t.Error("unexpected DNS request")
			return
		}
		id := binary.BigEndian.Uint16(b)
		if int(id) >= len(seen) || seen[id].Add(1) != 1 {
			t.Error("unexpected or replayed question", id)
			return
		}
		if id == 3 || id == 4 {
			waiting <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		b[2] |= 0x80 // NOERROR, empty answer
		w.Header().Set("Content-Type", dnsType)
		w.Write(b)
	}))
	dns.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if wrongDNS.Load() {
			return &tls.Config{Certificates: []tls.Certificate{good}, NextProtos: []string{"h2"}}, nil
		}
		return nil, nil
	}}
	dns.EnableHTTP2 = true
	dns.StartTLS()
	defer dns.Close()
	defer resume()
	policy := Policy{Web: true, Limit: 4, Dial: func(ctx context.Context, dst string) (exchange.Endpoint, error) {
		if dst != ip+":443" {
			return nil, ErrDenied
		}
		opens.Add(1)
		return dialTCP(ctx, dns.Listener.Addr().String())
	}, DialUDP: func(netip.AddrPort) (*net.UDPConn, error) { return nil, ErrDenied }}
	front := &roamServer{Gateway: NewGateway(ctx, map[identity.Pin]Policy{pins[0]: policy})}
	defer front.Gateway.Close()
	front.proto.Store(3)
	ln, pc := pairedListener(t)
	defer pc.Close()
	end := make(chan error, 1)
	go func() { end <- (link.Bindings{{TCP: ln, UDP: pc}}).Serve(ctx, cfg, front, nil) }()
	defer func() {
		cancel()
		if err := <-end; err != nil {
			t.Error(err)
		}
	}()
	cl := ClientConfig{Identity: device, ServerCertificate: server + ".pem", Interface: dev.Name, Remote: ln.Addr().String(), UDP: true}
	n, err := NewNative(ctx, NativeConfig{ClientConfig: cl, Managed: true, UDPStream: true, DNSHTTPSIP: ip, DNSLinkLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	n.dns.transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	r := EnableRoaming(ctx, n)
	if r == nil {
		n.Close()
		t.Fatal("no controller")
	}
	defer r.Close()
	if err := r.Check(ctx); err != nil {
		t.Fatal(err)
	}
	prepare := func() error { return r.Prepare(ctx, dev.Name, dev.Index, "127.0.0.1") }
	commit := func() {
		t.Helper()
		old := r.currentNative()
		if err := r.Commit(); err != nil {
			t.Fatal(err)
		}
		r.closing.Wait()
		if old == r.currentNative() || old.udp.ctx.Err() == nil {
			t.Fatal("old path still active")
		}
	}
	start := func(udp bool) net.Conn {
		app, core := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer core.Close()
			if udp {
				r.UDP(ctx, core, linkDNS4)
			} else {
				r.TCP(ctx, pipe{core}, dns6)
			}
		}()
		t.Cleanup(func() {
			app.Close()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("local DNS flow leak")
			}
		})
		return app
	}
	tcp := start(false)
	send := func(c net.Conn, id uint16) error {
		b := bytes.Clone(raw)
		binary.BigEndian.PutUint16(b, id)
		if c == tcp {
			b = append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
		}
		c.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, err := c.Write(b)
		return err
	}
	read := func(c net.Conn, id uint16) {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(4 * time.Second))
		if c == tcp {
			var sz [2]byte
			if _, err := io.ReadFull(c, sz[:]); err != nil || int(binary.BigEndian.Uint16(sz[:])) != len(raw) {
				t.Fatalf("reply %d prefix: %v", id, err)
			}
		}
		b := make([]byte, len(raw))
		_, err := io.ReadFull(c, b)
		var ans dnsmessage.Message
		want := dnsmessage.RCodeSuccess
		if id == 9 {
			want = dnsmessage.RCodeServerFailure
		}
		if err != nil || ans.Unpack(b) != nil || ans.ID != id || !ans.Response || ans.RCode != want || len(ans.Questions) != 1 || ans.Questions[0] != q.Questions[0] {
			t.Fatalf("reply %d code %d: %v", id, ans.RCode, err)
		}
	}
	ask := func(c net.Conn, id uint16) {
		t.Helper()
		if err := send(c, id); err != nil {
			t.Fatal(err)
		}
		read(c, id)
	}
	ask(tcp, 1)
	wrongGateway.Store(true)
	if prepare() == nil || r.currentNative() != n {
		t.Fatal("changed gateway admitted")
	}
	wrongGateway.Store(false)
	front.proto.Store(2)
	if err := prepare(); err != nil {
		t.Fatal(err)
	}
	r.Abort()
	r.closing.Wait()
	if err := prepare(); err != nil {
		t.Fatal(err)
	}
	udp := start(true)
	ask(udp, 2)
	// The server has both POSTs. Another UDP query waits on this same flow.
	if send(tcp, 3) != nil || send(udp, 4) != nil {
		t.Fatal("local send")
	}
	for range 2 {
		select {
		case <-waiting:
		case <-time.After(3 * time.Second):
			t.Fatal("missing pending request")
		}
	}
	queued := make(chan error, 1)
	go func() { queued <- send(udp, 5) }()
	commit()
	resume()
	read(udp, 4)
	if err := <-queued; err != nil {
		t.Fatal(err)
	}
	read(udp, 5)
	ask(udp, 6)
	read(tcp, 3)
	ask(tcp, 7)
	front.proto.Store(3)
	if err := prepare(); err != nil {
		t.Fatal(err)
	}
	commit()
	ask(tcp, 8)
	if opens.Load() != 1 || r.currentNative().dns != n.dns {
		t.Fatal("did not preserve the inner TLS stream")
	}
	// A new TLS connection must validate the same resolver and must
	// itself follow another handover.
	n.dns.transport.CloseIdleConnections()
	wrongDNS.Store(true)
	ask(tcp, 9)
	wrongDNS.Store(false)
	ask(tcp, 10)
	front.proto.Store(2)
	if err := prepare(); err != nil {
		t.Fatal(err)
	}
	commit()
	ask(tcp, 11)
	if opens.Load() != 3 || seen[9].Load() != 0 {
		t.Fatal("unexpected resolver dial or disclosure to wrong peer")
	}
}
