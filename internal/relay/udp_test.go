package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
	"github.com/quic-go/quic-go"
)

type limitedPath struct {
	datagrams
	packets [][]byte
}

func (l *limitedPath) SendDatagram(p []byte) error {
	if len(p) > 1150 {
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1150}
	}
	l.packets = append(l.packets, bytes.Clone(p))
	return nil
}

var testTarget = netip.MustParseAddrPort("1.1.1.1:443")

func TestUDPFragments(t *testing.T) {
	path := &limitedPath{}
	s := packetSender{stream: path}
	b := append(udpHeader(nil, testTarget), make([]byte, maxPayload)...)
	rand.Read(b[10:])
	for range 2 {
		if err := s.send(b); err != nil {
			t.Fatal(err)
		}
	}
	if len(path.packets) != 4 {
		t.Fatal("expected two pairs")
	}
	var a assembler
	now := time.Now()
	accept := func(i int) []byte { return a.accept(path.packets[i], now) }
	if accept(0) != nil || accept(3) != nil || !bytes.Equal(accept(2), b) {
		t.Fatal("missing or reordered halves stalled next packet")
	}
	now = now.Add(2 * time.Second)
	if accept(1) != nil {
		t.Fatal("accepted stale half")
	}
	for _, p := range [][]byte{nil, {0}, {1, 0, 0, 0, 0}, {2, 0, 0, 0, 0}, {1, 0, 0, 0, 0, 0}, {3, 1, 1, 1, 1, 1}, make([]byte, maxPacket+1)} {
		if _, _, ok := parseUDP(a.accept(p, now)); ok {
			t.Fatal("bad fragment")
		}
	}
}
func TestUDPRestrictions(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:443", "[::1]:443", "192.168.1.1:443", "[::ffff:10.1.1.1]:443", "1.1.1.1:53", "1.1.1.1:80"} {
		netaddr := netip.MustParseAddrPort(addr)
		if _, _, ok := parseUDP(append(udpHeader(nil, netaddr), 1)); ok {
			t.Fatal("bad destination accepted")
		}
		if _, err := dialPublicUDP(netaddr); !errors.Is(err, ErrDenied) {
			t.Fatal("dial allowed")
		}
	}
	for _, addr := range []string{"1.1.1.1:443", "[2606:4700:4700::1111]:443"} {
		dst := netip.MustParseAddrPort(addr)
		b := append(udpHeader(nil, dst), 1)
		if got, p, ok := parseUDP(b); !ok || got != dst || len(p) != 1 {
			t.Fatal("packet rejected")
		}
		for i := range len(b) {
			if _, _, ok := parseUDP(b[:i]); ok {
				t.Fatal("truncation")
			}
		}
		if _, _, ok := parseUDP(append(b, make([]byte, maxPayload)...)); ok {
			t.Fatal("oversize")
		}
		b[2] = 1
		if _, _, ok := parseUDP(b); ok {
			t.Fatal("SOCKS fragment")
		}
	}
	if _, err := (Device{Upstream: "127.0.0.1:443", UDP: true}).policy(); err == nil {
		t.Fatal("UDP without web")
	}
	if p, err := (Device{Web: true, UDP: true}).policy(); err != nil || p.DialUDP == nil {
		t.Fatal("missing opt-in")
	}
	if err := connect(t.Context(), ClientConfig{UDP: true}, nil); err == nil {
		t.Fatal("UDP without socks")
	}
}

func localUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

type udpLab struct {
	gateway   *Gateway
	client    ClientConfig
	addr      string
	calls     atomic.Int32
	tcpTarget atomic.Pointer[net.TCPAddr]
	tcpCalls  atomic.Int32
	v4, v6    *udpSwitch
}

func newUDPLab(t *testing.T, upstream *net.UDPAddr, options ...func(*ClientConfig)) *udpLab {
	t.Helper()
	return setupUDP(t, upstream, "", options...)
}

func setupUDP(t *testing.T, upstream *net.UDPAddr, primary string, options ...func(*ClientConfig)) *udpLab {
	t.Helper()
	return setupUDPLimit(t, upstream, primary, 1, options...)
}
func setupUDPLimit(t *testing.T, upstream *net.UDPAddr, primary string, limit int, options ...func(*ClientConfig)) *udpLab {
	t.Helper()
	dir := t.TempDir()
	server, device, other := filepath.Join(dir, "server"), filepath.Join(dir, "device"), filepath.Join(dir, "other")
	for _, id := range []string{server, device, other, filepath.Join(dir, "unknown"), filepath.Join(dir, "allowed")} {
		if err := identity.Generate(id, "127.0.0.1,::1"); err != nil {
			t.Fatal(err)
		}
	}
	cfg, pins, err := identity.Load(server, []string{device + ".pem", other + ".pem", filepath.Join(dir, "allowed.pem")}, true)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	p, _ := (Device{Web: true, UDP: true, Limit: limit}).policy()
	disabled, _ := (Device{Web: true}).policy()
	l := &udpLab{}
	// All egress is redirected to the test socket. Never contact the example IP.
	p.Dial = func(ctx context.Context, dst string) (exchange.Endpoint, error) {
		target := l.tcpTarget.Load()
		if target == nil || dst != testTarget.String() || !target.IP.IsLoopback() {
			return nil, ErrDenied
		}
		l.tcpCalls.Add(1)
		return dialTCP(ctx, target.String())
	}
	p.DialUDP = func(dst netip.AddrPort) (*net.UDPConn, error) {
		if dst != testTarget {
			return nil, ErrDenied
		}
		l.calls.Add(1)
		return net.DialUDP("udp4", nil, upstream)
	}
	l.gateway = NewGateway(ctx, map[identity.Pin]Policy{pins[0]: p, pins[1]: disabled, pins[2]: p})
	remote := localUDP(t)
	b := link.Bindings{{TCP: listener(t), UDP: remote}}
	local := listener(t)
	l.addr = local.Addr().String()
	l.client = ClientConfig{Identity: device, ServerCertificate: server + ".pem", Remote: remote.LocalAddr().String(), SOCKS: true, UDP: true}
	if primary != "" {
		v6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { v6.Close() })
		l.v4, l.v6 = &udpSwitch{PacketConn: remote}, &udpSwitch{PacketConn: v6}
		b[0].UDP = l.v4
		b = append(b, link.Binding{TCP: listener(t), UDP: l.v6})
		l.client.AlternateRemote = v6.LocalAddr().String()
		if primary == "v6" {
			l.client.Remote, l.client.AlternateRemote = l.client.AlternateRemote, l.client.Remote
		}
	}
	for _, option := range options {
		option(&l.client)
	}
	exits := make(chan error, 2)
	go func() { exits <- b.Serve(ctx, cfg, l.gateway, nil) }()
	go func() { exits <- connect(ctx, l.client, local) }()
	t.Cleanup(func() {
		cancel()
		for range 2 {
			select {
			case err := <-exits:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(4 * time.Second):
				t.Fatal("stuck shutdown")
			}
		}
		l.gateway.Close()
	})
	return l
}

func (l *udpLab) associate(t *testing.T, source uint16) (net.Conn, *net.UDPAddr) {
	t.Helper()
	c, err := net.DialTimeout("tcp", l.addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write(binary.BigEndian.AppendUint16([]byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0}, source))
	var b [12]byte
	if _, err := io.ReadFull(c, b[:]); err != nil || !bytes.Equal(b[:6], []byte{5, 0, 5, 0, 0, 1}) {
		t.Fatalf("SOCKS ASSOCIATE failed: %v %v", err, b)
	}
	return c, &net.UDPAddr{IP: b[6:10], Port: int(binary.BigEndian.Uint16(b[10:]))}
}

func TestUDPAssociation(t *testing.T) {
	echo := localUDP(t)
	l := newUDPLab(t, echo.LocalAddr().(*net.UDPAddr))
	go func() {
		var buf [4096]byte
		for {
			n, from, err := echo.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			echo.WriteToUDP(buf[:n], from)
		}
	}()
	c := localUDP(t)
	control, addr := l.associate(t, c.LocalAddr().(*net.UDPAddr).AddrPort().Port())
	for _, name := range []string{"other", "unknown", "device"} {
		cfg, _, err := identity.Load(filepath.Join(filepath.Dir(l.client.Identity), name), []string{l.client.ServerCertificate}, false)
		if err != nil {
			t.Fatal(err)
		}
		if link, err := openUDP(t.Context(), cfg, l.client.Remote, "", 0, ""); err == nil {
			link.conn.CloseWithError(0, "")
			t.Fatal("policy bypass", name)
		}
	}
	packet := append(udpHeader(nil, testTarget), 1)
	localUDP(t).WriteToUDP(packet, addr)
	c.WriteToUDP(append(udpHeader(nil, netip.MustParseAddrPort("127.0.0.1:443")), 1), addr)
	c.WriteToUDP(append(packet, make([]byte, maxPayload)...), addr)
	c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	var buf [4096]byte
	if _, _, err := c.ReadFromUDP(buf[:]); err == nil || l.calls.Load() != 0 {
		t.Fatal("bad source or target reached gateway")
	}
	for _, size := range []int{1, 1200, 1350, 2048, 1} {
		data := make([]byte, size)
		rand.Read(data)
		b := append(udpHeader(nil, testTarget), data...)
		c.SetDeadline(time.Now().Add(time.Second))
		if _, err := c.WriteToUDP(b, addr); err != nil {
			t.Fatal(err)
		}
		n, _, err := c.ReadFromUDP(buf[:])
		if err != nil || !bytes.Equal(b, buf[:n]) {
			t.Fatalf("UDP echo %d returned %d: %v", size, n, err)
		}
	}
	if l.calls.Load() != 1 {
		t.Fatal("socket not reused")
	}
	control.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		l.gateway.mu.Lock()
		active := len(l.gateway.udp)
		l.gateway.mu.Unlock()
		if active == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("control close did not release association")
		}
		time.Sleep(time.Millisecond)
	}
}

// Wrap only the inner QUIC client's socket. Every packet goes through
// the real SOCKS listener, outer HTTP/3 connection and gateway.
type socksPacketConn struct {
	cut func()
	net.PacketConn
	relay, upstream net.Addr
	every           uint64
	writes, lost    atomic.Uint64
}

func (c *socksPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	n := c.writes.Add(1)
	if n == 40 && c.cut != nil {
		c.cut()
	}
	if c.every > 0 && n%c.every == 0 {
		c.lost.Add(1)
		return len(p), nil
	}
	_, err := c.PacketConn.WriteTo(append(udpHeader(nil, testTarget), p...), c.relay)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}
func (c *socksPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	var buf [maxPacket + 1]byte
	for {
		n, src, err := c.PacketConn.ReadFrom(buf[:])
		if err != nil {
			return 0, nil, err
		}
		dst, p, ok := parseUDP(buf[:n])
		if ok && dst == testTarget && src.String() == c.relay.String() {
			return copy(b, p), c.upstream, nil
		}
	}
}

func TestInnerQUIC(t *testing.T) {
	for _, e := range []struct {
		name    string
		every   uint64
		primary string
	}{{"clean", 0, ""}, {"loss", 37, ""}, {"dropIPv4", 0, "v4"}, {"dropIPv6", 0, "v6"}} {
		t.Run(e.name, func(t *testing.T) {
			upstream := localUDP(t)
			l := setupUDP(t, upstream.LocalAddr().(*net.UDPAddr), e.primary)
			_, relay := l.associate(t, 0)
			pc := &socksPacketConn{PacketConn: localUDP(t), relay: relay, upstream: upstream.LocalAddr(), every: e.every}
			if e.primary != "" {
				path := l.v4
				if e.primary == "v6" {
					path = l.v6
				}
				pc.cut = func() { path.mute.Store(true) }
			}
			// Use a separate pinned pair for the application inside the tunnel.
			dir := t.TempDir()
			client, server := filepath.Join(dir, "c"), filepath.Join(dir, "s")
			for _, id := range []string{client, server} {
				if err := identity.Generate(id, "127.0.0.1"); err != nil {
					t.Fatal(err)
				}
			}
			sc, _, err := identity.Load(server, []string{client + ".pem"}, true)
			if err != nil {
				t.Fatal(err)
			}
			cc, _, err := identity.Load(client, []string{server + ".pem"}, false)
			if err != nil {
				t.Fatal(err)
			}
			sc.NextProtos = []string{"lab"}
			cc.NextProtos = sc.NextProtos
			cc.ServerName = "127.0.0.1"
			listener, err := quic.Listen(upstream, sc, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				conn, err := listener.Accept(ctx)
				if err != nil {
					done <- err
					return
				}
				stream, err := conn.AcceptStream(ctx)
				if err != nil {
					done <- err
					return
				}
				deadline, _ := ctx.Deadline()
				stream.SetDeadline(deadline)
				if _, err = io.Copy(stream, io.LimitReader(stream, 1<<20)); err == nil {
					err = stream.Close()
				}
				done <- err
			}()
			data := make([]byte, 256<<10)
			rand.Read(data)
			start := time.Now()
			conn, err := quic.Dial(ctx, pc, upstream.LocalAddr(), cc, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.CloseWithError(0, "")
			stream, err := conn.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			deadline, _ := ctx.Deadline()
			stream.SetDeadline(deadline)
			sent := make(chan error, 1)
			go func() {
				_, err := stream.Write(data)
				if err == nil {
					err = stream.Close()
				}
				sent <- err
			}()
			result, err := io.ReadAll(io.LimitReader(stream, 1<<20))
			if err != nil || !bytes.Equal(result, data) {
				t.Fatalf("inner QUIC returned %d bytes, %v", len(result), err)
			}
			if err := <-sent; err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if e.every != 0 && pc.lost.Load() == 0 {
				t.Fatal("loss not exercised")
			}
			if e.primary != "" {
				if pc.writes.Load() < 40 || l.calls.Load() != 1 || l.epoch() != 1 || l.v4.writes.Load() == 0 || l.v6.writes.Load() == 0 {
					t.Fatal("did not resume on one upstream socket")
				}
			}
			t.Logf("verified %d bytes each way in %s, intentionally dropped %d inner client packets of %d", len(data), time.Since(start), pc.lost.Load(), pc.writes.Load())
		})
	}
}

func TestUDPAlternate(t *testing.T) {
	silent, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	target := localUDP(t)
	l := newUDPLab(t, target.LocalAddr().(*net.UDPAddr), func(c *ClientConfig) {
		c.AlternateRemote, c.Remote = c.Remote, silent.LocalAddr().String()
	})
	_, relay := l.associate(t, 0)
	var buf [2048]byte
	silent.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := silent.ReadFromUDP(buf[:]); err != nil {
		t.Fatal("primary not exercised", err)
	}
	c := localUDP(t)
	b := append(udpHeader(nil, testTarget), 123)
	if _, err := c.WriteToUDP(b, relay); err != nil {
		t.Fatal(err)
	}
	target.SetReadDeadline(time.Now().Add(time.Second))
	if n, _, err := target.ReadFromUDP(buf[:]); err != nil || n != 1 || buf[0] != 123 {
		t.Fatal("failed IPv4 backup", err)
	}
}

func TestUDPDisabled(t *testing.T) {
	g := NewGateway(t.Context(), map[identity.Pin]Policy{{}: {Dial: webDial, Limit: 1}})
	defer g.Close()
	if g.SupportsDatagrams() {
		t.Error("unexpected datagram support")
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	b.SetDeadline(time.Now().Add(time.Second))
	done := make(chan error, 1)
	go func() { _, _, err := socksRequest(a, false); done <- err }()
	b.Write([]byte{5, 1, 0})
	var reply [10]byte
	if _, err := io.ReadFull(b, reply[:2]); err != nil {
		t.Fatal(err)
	}
	b.Write([]byte{5, 3, 0, 1})
	if _, err := io.ReadFull(b, reply[:]); err != nil || reply[1] != 7 {
		t.Fatal("expected command not supported", err)
	}
	if !errors.Is(<-done, ErrDenied) {
		t.Fatal("UDP opt-in bypassed")
	}
}

// Isolate encapsulation costs from socket and QUIC allocations.
type fragmentSink struct {
	datagrams
	limit int
}

var errSplit = &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1150}

func (s fragmentSink) SendDatagram(p []byte) error {
	if len(p) > s.limit {
		return errSplit
	}
	return nil
}

func BenchmarkUDPSplit(b *testing.B) {
	p := append(udpHeader(nil, testTarget), make([]byte, 1350)...)
	path := &limitedPath{}
	s := packetSender{stream: path}
	if err := s.send(p); err != nil {
		b.Fatal(err)
	}
	b.Run("send", func(b *testing.B) {
		sender := packetSender{stream: fragmentSink{limit: 1150}}
		b.ReportAllocs()
		for b.Loop() {
			if err := sender.send(p); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("receive", func(b *testing.B) {
		var a assembler
		now := time.Now()
		b.ReportAllocs()
		for b.Loop() {
			a.accept(path.packets[0], now)
			if len(a.accept(path.packets[1], now)) != len(p) {
				b.Fatal("missing packet")
			}
		}
	})
}
