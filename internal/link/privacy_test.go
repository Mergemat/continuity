package link

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/identity"
)

// These wrappers sit below TLS and QUIC on the test server's own sockets.
// Keep both directions in memory, including the initial handshake.
type testWire struct {
	mu             sync.Mutex
	in, out        bytes.Buffer
	armed, damaged atomic.Bool
}

func (w *testWire) record(dst *bytes.Buffer, p []byte) {
	w.mu.Lock()
	defer w.mu.Unlock()
	dst.Write(p)
}

func (w *testWire) outgoing(p []byte) []byte {
	// Only after a verified HEAD, flip one bit in one large response.
	// Never modify the caller's buffer, which may be reused on a retry.
	if len(p) > 900 && w.armed.Load() && w.damaged.CompareAndSwap(false, true) {
		p = bytes.Clone(p)
		p[len(p)-1] ^= 1
	}
	return p
}

type wireListener struct {
	net.Listener
	wire *testWire
}

func (l wireListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return wireConn{c, l.wire}, nil
}

type wireConn struct {
	net.Conn
	wire *testWire
}

func (c wireConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.wire.record(&c.wire.in, p[:n])
	return n, err
}

func (c wireConn) Write(p []byte) (int, error) {
	p = c.wire.outgoing(p)
	n, err := c.Conn.Write(p)
	c.wire.record(&c.wire.out, p[:n])
	return n, err
}

// Forward buffer sizing without exposing optimized UDP methods that
// would bypass ReadFrom and WriteTo.
type bufferedPackets interface {
	net.PacketConn
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
}

type wirePackets struct {
	bufferedPackets
	wire *testWire
}

func (c wirePackets) ReadFrom(p []byte) (int, net.Addr, error) {
	n, a, err := c.bufferedPackets.ReadFrom(p)
	c.wire.record(&c.wire.in, p[:n])
	return n, a, err
}

func (c wirePackets) WriteTo(p []byte, a net.Addr) (int, error) {
	p = c.wire.outgoing(p)
	n, err := c.bufferedPackets.WriteTo(p, a)
	c.wire.record(&c.wire.out, p[:n])
	return n, err
}

func wireIdentity(t *testing.T) string {
	t.Helper()
	id := filepath.Join(t.TempDir(), "id")
	pub, key, err := identity.NewPair("127.0.0.1", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(id+".pem", pem.EncodeToMemory(pub), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(id+".key", pem.EncodeToMemory(key), 0600); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestExchangeWirePrivacy(t *testing.T) {
	for path := range 2 {
		t.Run(Protocol(path), func(t *testing.T) { testExchangeWire(t, path, false) })
	}
}

func TestExchangeWireIntegrity(t *testing.T) {
	for path := range 2 {
		t.Run(Protocol(path), func(t *testing.T) { testExchangeWire(t, path, true) })
	}
}

func testExchangeWire(t *testing.T, path int, damage bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	gateway, device := wireIdentity(t), wireIdentity(t)
	server, _, err := identity.Load(gateway, []string{device + ".pem"}, true)
	if err != nil {
		t.Fatal(err)
	}
	client, _, err := identity.Load(device, []string{gateway + ".pem"}, false)
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	var wires [2]testWire
	bindings := Bindings{{TCP: wireListener{tcp, &wires[1]}, UDP: wirePackets{udp, &wires[0]}}}
	proto := Protocol(path)
	var verified atomic.Int32
	verifyPin := client.VerifyConnection
	if verifyPin == nil {
		t.Fatal("missing gateway pin verification")
	}
	client.VerifyConnection = func(state tls.ConnectionState) error {
		if err := verifyPin(state); err != nil {
			return err
		}
		if state.Version != tls.VersionTLS13 || state.DidResume || state.NegotiatedProtocol != proto ||
			!state.PeerCertificates[0].Equal(server.Certificates[0].Leaf) {
			return errors.New("unexpected gateway TLS state")
		}
		verified.Add(1)
		return nil
	}
	pool, err := NewPool(ctx, client, new(net.Dialer), udp.LocalAddr().String(), tcp.Addr().String(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	paths := pool.paths[0]
	paths[path^1].Transport = disabledPath{}
	c := exchange.NewClient(paths, 3*time.Second)

	var hellos, requests atomic.Int32
	var token atomic.Value
	server.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		hellos.Add(1)
		if hello.ServerName != "" || !slices.Equal(hello.SupportedProtos, []string{proto}) {
			return nil, errors.New("unexpected SNI or ALPN")
		}
		return nil, nil
	}
	const target = "wire-destination.example.invalid:8443"
	upMarker, downMarker := []byte("test-upload-23801c975d423761"), []byte("test-download-3acf695f9862ce1b")
	upload, download := bytes.Repeat(upMarker, 1024), bytes.Repeat(downMarker, 2048)
	origin := &fixtureEndpoint{Reader: bytes.NewReader(download)}
	app := &fixtureEndpoint{Reader: bytes.NewReader(upload)}
	session := exchange.NewSession(ctx, origin)
	defer session.Close()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := r.TLS
		if state == nil || !state.HandshakeComplete || state.Version != tls.VersionTLS13 || state.DidResume ||
			state.NegotiatedProtocol != proto || r.ProtoMajor != 3-path || state.ServerName != "" ||
			len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			!state.PeerCertificates[0].Equal(client.Certificates[0].Leaf) {
			t.Error("unexpected transport or unverified client identity")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		requests.Add(1)
		if r.Method == http.MethodHead {
			id := strings.TrimPrefix(r.URL.Path, "/")
			if len(id) != 32 || r.Header.Get("Exchange-Target") != target {
				t.Error("missing authenticated target or session token")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			token.Store(id)
			w.Header().Set("Exchange-Connected", "1")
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
	wire := &wires[path]
	err = c.Connect(ctx, app, target, func(err error) error {
		if err == nil && damage {
			wire.armed.Store(true)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("exchange failed (%T), requests=%d verified=%d", err, requests.Load(), verified.Load())
	}
	if err := session.Wait(); err != nil {
		t.Fatal(err)
	}
	session.Close()
	if !bytes.Equal(app.dst.Bytes(), download) || !bytes.Equal(origin.dst.Bytes(), upload) {
		t.Fatal("application data was lost, duplicated or altered")
	}
	id, _ := token.Load().(string)
	if len(id) != 32 || verified.Load() == 0 || requests.Load() == 0 || c.Active() != path || c.Opened()[path^1] {
		t.Fatal("missing handshake, metadata or unexpected path")
	}
	if wire.damaged.Load() != damage || damage && proto == "h2" && (verified.Load() < 2 || c.SamePathRetries() == 0) {
		t.Fatal("invalid fault injection or TLS stream recovered without reauthentication")
	}
	if proto == "h3" && (hellos.Load() != 1 || verified.Load() != 1 || c.SamePathRetries() != 0) {
		t.Fatal("QUIC did not complete on the original authenticated connection")
	}
	wire.mu.Lock()
	defer wire.mu.Unlock()
	if wire.in.Len() < len(upload) || wire.out.Len() < len(download) {
		t.Fatal("incomplete bidirectional wire capture")
	}
	// A literal marker check supplements the verified handshake and
	// byte-for-byte delivery checks. It cannot prove secrecy by itself.
	markers := [][]byte{[]byte(target), []byte(id), upMarker, downMarker}
	for _, cfg := range []*tls.Config{client, server} {
		leaf := cfg.Certificates[0].Leaf
		markers = append(markers, leaf.Raw, leaf.RawSubjectPublicKeyInfo)
	}
	for i, marker := range markers {
		if bytes.Contains(wire.in.Bytes(), marker) || bytes.Contains(wire.out.Bytes(), marker) {
			t.Fatalf("plaintext marker %d appeared on the wire", i)
		}
	}
	t.Logf("TLS1.3 ALPN=%s SNI=absent mTLS=verified resumed=false gateway_verifications=%d requests=%d app_up/down=%d/%d wire_up/down=%d/%d plaintext=0/%d fault=%t retries=%d",
		proto, verified.Load(), requests.Load(), len(upload), len(download), wire.in.Len(), wire.out.Len(), len(markers), damage, c.SamePathRetries())
}
