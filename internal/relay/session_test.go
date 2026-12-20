package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
	"github.com/Mergemat/continuity/internal/ports"
)

// Count bytes below TLS on our own loopback listener. The fixture
// records no application data, destination history or key material.
type wireCount struct {
	inspect                                         atomic.Pointer[sessionTrace]
	tcp, up, down, packets, quic, requests, origins atomic.Int64
	last                                            atomic.Pointer[countedSocket]
}

type countedListener struct {
	net.Listener
	meter *wireCount
}
type countedSocket struct {
	net.Conn
	silent atomic.Bool
	meter  *wireCount
}
type countedPackets struct {
	net.PacketConn
	meter *wireCount
}
type countedServer struct {
	*Gateway
	meter *wireCount
}

func (l countedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	s := &countedSocket{Conn: c, meter: l.meter}
	l.meter.tcp.Add(1)
	l.meter.last.Store(s)
	return s, nil
}
func (c *countedSocket) Read(b []byte) (int, error) {
	n, e := c.Conn.Read(b)
	if trace := c.meter.inspect.Load(); trace != nil {
		trace.record(true, b[:n])
	}
	c.meter.up.Add(int64(n))
	return n, e
}
func (c *countedSocket) Write(b []byte) (int, error) {
	if c.silent.Load() {
		return len(b), nil
	}
	n, e := c.Conn.Write(b)
	if trace := c.meter.inspect.Load(); trace != nil {
		trace.record(false, b[:n])
	}
	c.meter.down.Add(int64(n))
	return n, e
}
func (c countedPackets) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, e := c.PacketConn.ReadFrom(b)
	if n > 0 {
		c.meter.packets.Add(1)
		c.meter.quic.Add(int64(n))
	}
	return n, a, e
}
func (c countedPackets) WriteTo(b []byte, a net.Addr) (int, error) {
	n, e := c.PacketConn.WriteTo(b, a)
	if n > 0 {
		c.meter.packets.Add(1)
		c.meter.quic.Add(int64(n))
	}
	return n, e
}
func (s countedServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.meter.requests.Add(1)
	s.Gateway.ServeHTTP(w, r)
}

type sessionLab struct {
	meter     *wireCount
	gateway   *Gateway
	config    NativeConfig
	serverTLS *tls.Config
	device    identity.Pin
}

func (m *wireCount) bytes() int64 { return m.up.Load() + m.down.Load() + m.quic.Load() }

func sessionFixture(t *testing.T, change func(*Policy), wrap func(http.Handler) http.Handler) *sessionLab {
	t.Helper()
	dir := t.TempDir()
	server, device := filepath.Join(dir, "gateway"), filepath.Join(dir, "client")
	for _, name := range []string{server, device} {
		if err := identity.Generate(name, "127.0.0.1,::1"); err != nil {
			t.Fatal(err)
		}
	}
	cfg, pins, err := identity.Load(server, []string{device + ".pem"}, true)
	if err != nil {
		t.Fatal(err)
	}
	meter := new(wireCount)
	udp := localUDP(t)
	go func() {
		var b [4096]byte
		for {
			n, addr, err := udp.ReadFromUDP(b[:])
			if err != nil {
				return
			}
			udp.WriteToUDP(b[:n], addr)
		}
	}()
	origin, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { origin.Close() })
	go func() {
		for {
			c, err := origin.Accept()
			if err != nil {
				return
			}
			meter.origins.Add(1)
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(30 * time.Second))
				io.Copy(c, c)
			}()
		}
	}()
	extra, err := ports.Parse("7443", "7444")
	if err != nil {
		t.Fatal(err)
	}
	p := Policy{Web: true, Limit: 512, Extra: extra,
		Dial: func(ctx context.Context, _ string) (exchange.Endpoint, error) {
			return dialTCP(ctx, origin.Addr().String())
		},
		DialUDP: func(_ netip.AddrPort) (*net.UDPConn, error) {
			return net.DialUDP("udp4", nil, udp.LocalAddr().(*net.UDPAddr))
		},
	}
	if change != nil {
		change(&p)
	}
	ctx, cancel := context.WithCancel(t.Context())
	g := NewGateway(ctx, map[identity.Pin]Policy{pins[0]: p})
	var h http.Handler = countedServer{g, meter}
	if wrap != nil {
		h = wrap(h)
	}
	tcp, packet := pairedListener(t)
	b := link.Bindings{{TCP: countedListener{tcp, meter}, UDP: countedPackets{packet, meter}}}
	done := make(chan error, 1)
	go func() { done <- b.Serve(ctx, cfg, h, nil) }()
	t.Cleanup(func() { cancel(); g.Close(); <-done; b.Close() })
	return &sessionLab{meter: meter, gateway: g, serverTLS: cfg, device: pins[0], config: NativeConfig{
		ClientConfig: ClientConfig{Identity: device, ServerCertificate: server + ".pem", Remote: tcp.Addr().String(), Interface: "lo0", UDP: true},
		Session:      true, UDPStream: true, Managed: true, Extended: true}}
}

func (l *sessionLab) client(t *testing.T) *Native {
	t.Helper()
	ctx := t.Context()
	if runtime.GOOS == "darwin" {
		n, err := NewNative(ctx, l.config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(n.Close)
		return n
	}
	// Packet interface binding is macOS-only. Exercise the very same
	// pinned transport and server with a plain loopback dialer elsewhere.
	c := l.config.ClientConfig
	cfg, _, err := identity.Load(c.Identity, []string{c.ServerCertificate}, false)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := newSessionClient(ctx, new(net.Dialer), cfg, c)
	if err != nil {
		t.Fatal(err)
	}
	n := &Native{config: c, managed: true, extended: l.config.Extended, session: sc, tls: cfg}
	if err = n.setupDNS(ctx, l.config.DNSHTTPSIP); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	return n
}

func sessionCheck(t *testing.T, n *Native) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := n.Check(ctx); err != nil {
		t.Fatal(err)
	}
}

func echoSession(ctx context.Context, n *Native, payload []byte, udp bool) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	a, b := net.Pipe()
	defer a.Close()
	a.SetDeadline(time.Now().Add(12 * time.Second))
	dst := testTarget
	if udp {
		go n.UDP(ctx, b, dst)
	} else {
		go n.TCP(ctx, pipe{b}, dst)
	}
	written := make(chan error, 1)
	go func() { _, err := a.Write(payload); written <- err }()
	out := make([]byte, len(payload))
	if _, err := io.ReadFull(a, out); err != nil {
		return fmt.Errorf("read echo: %w", err)
	}
	if !bytes.Equal(payload, out) {
		return fmt.Errorf("echo changed")
	}
	return <-written
}

func TestSessionSharedTransport(t *testing.T) {
	lab := sessionFixture(t, nil, nil)
	n := lab.client(t)
	sessionCheck(t, n)
	if n.udp != nil || n.pool != nil || n.session == nil {
		t.Fatal("parallel transport initialized")
	}
	if !n.Allow(netip.MustParseAddrPort("1.1.1.1:7443"), false) || !n.Allow(netip.MustParseAddrPort("1.1.1.1:7444"), true) {
		t.Fatal("missing extra grants")
	}
	if n.Allow(netip.MustParseAddrPort("1.1.1.1:53"), false) {
		t.Fatal("public DNS bypass")
	}
	for _, udp := range []bool{false, true} {
		if err := echoSession(t.Context(), n, []byte("hello through one transport"), udp); err != nil {
			t.Fatal(err)
		}
	}
	if err := echoSession(t.Context(), n, bytes.Repeat([]byte("abc123"), 1<<20), false); err != nil {
		t.Fatal(err)
	}
	m := lab.meter
	t.Logf("outer TCP=%d UDP datagrams=%d HTTP requests=%d TLS bytes=%d", m.tcp.Load(), m.packets.Load(), m.requests.Load(), m.bytes())
	if m.tcp.Load() != 1 || m.packets.Load() != 0 || m.requests.Load() != 1 {
		t.Fatal("unexpected outer traffic")
	}
}

func TestSessionConcurrent(t *testing.T) {
	lab := sessionFixture(t, nil, nil)
	// Exercise the full burst even on a memory-constrained build runner.
	lab.gateway.resize(48)
	n := lab.client(t)
	var wg sync.WaitGroup
	for i := range 128 {
		wg.Go(func() {
			data := bytes.Repeat([]byte{byte(i), 42}, 400)
			if err := echoSession(t.Context(), n, data, i%4 == 0); err != nil {
				t.Errorf("flow %d: %v", i, err)
			}
		})
	}
	wg.Wait()
	m := lab.meter
	t.Logf("outer TCP=%d datagrams=%d requests=%d bytes=%d", m.tcp.Load(), m.packets.Load(), m.requests.Load(), m.bytes())
	if m.tcp.Load() != 1 || m.packets.Load() != 0 || m.requests.Load() != 1 || m.origins.Load() != 96 {
		t.Fatal("unexpected fanout")
	}
}

func TestSessionReconnect(t *testing.T) {
	lab := sessionFixture(t, nil, nil)
	n := lab.client(t)
	sessionCheck(t, n)
	a, b := net.Pipe()
	defer a.Close()
	a.SetDeadline(time.Now().Add(5 * time.Second))
	go n.TCP(t.Context(), pipe{b}, testTarget)
	if _, err := a.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(a, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}

	lab.meter.last.Load().Close()
	if _, err := a.Write([]byte("b")); err != nil {
		t.Fatal(err)
	}
	var got [1]byte
	if _, err := io.ReadFull(a, got[:]); err != nil || got[0] != 'b' {
		t.Fatalf("lost a flow across replacement: %q %v", got, err)
	}
	if lab.meter.origins.Load() != 1 || lab.meter.tcp.Load() != 2 {
		t.Fatal("replacement opened a duplicate destination")
	}
}

func TestSessionIdleLoss(t *testing.T) {
	lab := sessionFixture(t, nil, nil)
	n := lab.client(t)
	sessionCheck(t, n)
	old := n.session.active
	lab.meter.last.Load().Close()
	select {
	case <-old.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("did not retire unused session")
	}
	if lab.meter.tcp.Load() != 1 {
		t.Fatal("idle redial")
	}
	if err := echoSession(t.Context(), n, []byte("fresh"), false); err != nil {
		t.Fatal(err)
	}
	if lab.meter.tcp.Load() != 2 || lab.meter.origins.Load() != 1 {
		t.Fatal("unexpected fresh connection count")
	}
}

func TestSessionHandshakeFailures(t *testing.T) {
	for _, name := range []string{"policy", "empty-grant", "old-gateway", "timeout", "server-pin", "client-pin", "duplicate-header", "classical-only"} {
		t.Run(name, func(t *testing.T) {
			lab := sessionFixture(t, func(p *Policy) {
				if name == "empty-grant" {
					p.Extra = ports.Grant{}
				}
				if name == "policy" {
					p.DialUDP = nil
				}
			}, func(real http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch name {
					case "old-gateway":
						w.WriteHeader(http.StatusNotFound)
					case "timeout":
						<-r.Context().Done()
					case "duplicate-header":
						w.Header().Add(muxHeader, muxVersion)
						w.Header().Add(muxHeader, muxVersion)
						w.WriteHeader(200)
						http.NewResponseController(w).Flush()
					default:
						real.ServeHTTP(w, r)
					}
				})
			})
			if name == "server-pin" || name == "client-pin" {
				other := filepath.Join(t.TempDir(), "other")
				if err := identity.Generate(other, "127.0.0.1"); err != nil {
					t.Fatal(err)
				}
				if name == "server-pin" {
					lab.config.ServerCertificate = other + ".pem"
				} else {
					lab.config.Identity = other
				}
			}
			n := lab.client(t)
			if name == "classical-only" {
				n.session.transport.TLSClientConfig.CurvePreferences = []tls.CurveID{tls.X25519}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			if n.Check(ctx) == nil {
				t.Fatal("accepted invalid handshake")
			}
			if n.grant.Load() != nil || lab.meter.origins.Load() != 0 || lab.meter.packets.Load() != 0 || lab.meter.tcp.Load() != 1 {
				t.Fatal("grant, destination or fallback on rejected handshake")
			}
		})
	}
}

func TestSessionBudgetAndPolicy(t *testing.T) {
	lab := sessionFixture(t, func(p *Policy) { p.Limit = 1 }, nil)
	n := lab.client(t)
	sessionCheck(t, n)
	a, b := net.Pipe()
	defer a.Close()
	a.SetDeadline(time.Now().Add(5 * time.Second))
	go n.TCP(t.Context(), pipe{b}, testTarget)
	check := func() {
		msg := []byte("control")
		if _, err := a.Write(msg); err != nil {
			t.Fatal(err)
		}
		out := make([]byte, len(msg))
		if _, err := io.ReadFull(a, out); err != nil || !bytes.Equal(msg, out) {
			t.Fatal("control flow failed", err)
		}
	}
	check()
	if err := echoSession(t.Context(), n, []byte("over limit"), false); err == nil {
		t.Fatal("exceeded device limit")
	}
	check()
	if lab.meter.origins.Load() != 1 {
		t.Fatal("dialed over limit")
	}
	g := lab.gateway
	grant := g.policies[lab.device]
	g.mu.Lock()
	full := g.full(lab.device, grant)
	g.mu.Unlock()
	if !full {
		t.Fatal("separate budget from legacy sessions")
	}
	grant.Limit = 4
	for _, dst := range []string{"127.0.0.1:443", "[::1]:443", "169.254.10.1:443", "1.1.1.1:53", "1.1.1.1:22"} {
		for _, udp := range []bool{false, true} {
			dial, _ := g.admission(lab.device, grant)(netip.MustParseAddrPort(dst), udp)
			if dial != nil {
				t.Fatal("admitted forbidden destination")
			}
		}
	}
}

func TestSessionMidTransfer(t *testing.T) {
	lab := sessionFixture(t, nil, nil)
	n := lab.client(t)
	sessionCheck(t, n)
	a, b := net.Pipe()
	defer a.Close()
	a.SetDeadline(time.Now().Add(15 * time.Second))
	go n.TCP(t.Context(), pipe{b}, testTarget)
	// A random echo has concurrent upload and download. Cut the real outer
	// socket twice. A trailing marker catches repetition of the final bytes.
	source := make([]byte, 10<<20)
	rand.Read(source)
	result := make([]byte, len(source))
	written := make(chan error, 1)
	go func() { _, err := a.Write(source); written <- err }()
	at := 0
	for i, end := range []int{(1 << 20) + 19, (7 << 20) + 367, len(source)} {
		if _, err := io.ReadFull(a, result[at:end]); err != nil {
			t.Fatalf("cut %d: %v", i, err)
		}
		if !bytes.Equal(source[at:end], result[at:end]) {
			t.Fatalf("gap or duplicate after %d bytes", at)
		}
		at = end
		if end < len(source) {
			lab.meter.last.Load().Close()
		}
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if _, err := a.Write([]byte("done")); err != nil {
		t.Fatal(err)
	}
	var marker [4]byte
	if _, err := io.ReadFull(a, marker[:]); err != nil || string(marker[:]) != "done" {
		t.Fatalf("wrong marker %v", err)
	}
	if lab.meter.tcp.Load() != 3 || lab.meter.origins.Load() != 1 || lab.meter.packets.Load() != 0 {
		t.Fatalf("outer=%d origin=%d packets=%d", lab.meter.tcp.Load(), lab.meter.origins.Load(), lab.meter.packets.Load())
	}
}

func TestSessionSlowSibling(t *testing.T) {
	lab := sessionFixture(t, nil, nil)
	n := lab.client(t)
	sessionCheck(t, n)
	slow, conn := net.Pipe()
	defer slow.Close()
	slow.SetDeadline(time.Now().Add(12 * time.Second))
	go n.TCP(t.Context(), pipe{conn}, testTarget)
	completed := make(chan error, 1)
	go func() { _, err := slow.Write(make([]byte, 7<<20)); completed <- err }()
	// Fill the slow flow's input window and leave it unread while small
	// interactive TCP requests and UDP replies continue in both directions.
	deadline := time.Now().Add(5 * time.Second)
	for lab.meter.down.Load() < 2<<20 {
		if time.Now().After(deadline) {
			t.Fatal("slow window did not fill")
		}
		time.Sleep(2 * time.Millisecond)
	}
	for i := range 10 {
		if err := echoSession(t.Context(), n, []byte{byte(i)}, i%2 == 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := io.CopyN(io.Discard, slow, 7<<20); err != nil {
		t.Fatal(err)
	}
	if err := <-completed; err != nil {
		t.Fatal(err)
	}
	if lab.meter.tcp.Load() != 1 {
		t.Fatal("unexpected reconnect")
	}
}

func TestSessionSilentLoss(t *testing.T) {
	if testing.Short() {
		t.Skip("tests the real progress timer")
	}
	lab := sessionFixture(t, nil, nil)
	n := lab.client(t)
	sessionCheck(t, n)
	a, b := net.Pipe()
	defer a.Close()
	a.SetDeadline(time.Now().Add(16 * time.Second))
	go n.TCP(t.Context(), pipe{b}, testTarget)
	check := func(marker byte) {
		if _, err := a.Write([]byte{marker}); err != nil {
			t.Fatal(err)
		}
		var got [1]byte
		if _, err := io.ReadFull(a, got[:]); err != nil || got[0] != marker {
			t.Fatalf("missing response after silent loss: %v", err)
		}
	}
	check(1)
	// Keep the server TCP connection open but lose all its subsequent
	// writes below TLS. The replacement uses a fresh working socket.
	lab.meter.last.Load().silent.Store(true)
	start := time.Now()
	check(2)
	t.Logf("silent path recovered in %v", time.Since(start))
	check(3)
	if lab.meter.tcp.Load() != 2 || lab.meter.origins.Load() != 1 || lab.meter.packets.Load() != 0 {
		t.Fatal("unexpected redial or duplicate destination")
	}
}

// No application write follows the initial request. A busy one-way transfer
// must recover even if the broken TCP path never reports an error.
func TestSessionSilentDownload(t *testing.T) {
	if testing.Short() {
		t.Skip("uses the real quiet period")
	}
	source, destination := net.Pipe()
	defer source.Close()
	defer destination.Close()
	var dials atomic.Int64
	lab := sessionFixture(t, func(p *Policy) {
		p.Dial = func(context.Context, string) (exchange.Endpoint, error) {
			dials.Add(1)
			return pipe{destination}, nil
		}
	}, nil)
	n := lab.client(t)
	sessionCheck(t, n)
	a, b := net.Pipe()
	defer a.Close()
	until := time.Now().Add(8 * time.Second)
	a.SetDeadline(until)
	source.SetDeadline(until)
	go n.TCP(t.Context(), pipe{b}, testTarget)
	transfer := func(size int) {
		t.Helper()
		payload := make([]byte, size)
		rand.Read(payload)
		sent := make(chan error, 1)
		go func() { _, err := source.Write(payload); sent <- err }()
		got := make([]byte, size)
		if _, err := io.ReadFull(a, got); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("download failed after a silent stall: %v", err)
		}
		if err := <-sent; err != nil {
			t.Fatal(err)
		}
	}
	transfer(320 << 10)
	lab.meter.last.Load().silent.Store(true)
	transfer(128 << 10)
	transfer(32)
	if lab.meter.tcp.Load() != 2 || dials.Load() != 1 || lab.meter.packets.Load() != 0 {
		t.Fatal("expected one replacement, same destination")
	}
}
