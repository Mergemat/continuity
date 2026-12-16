package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
)

// Only grant HEADs are filtered. The old QUIC and HTTP/2 connections
// can keep carrying traffic while we try an unauthenticated candidate.
type roamServer struct {
	*Gateway
	proto    atomic.Int32
	changed  atomic.Bool
	heads    atomic.Int32
	attempts [4]atomic.Int32
	closed   [4]atomic.Bool
	silent   [4]atomic.Bool
	blockTCP *atomic.Bool
}
type changedPolicy struct{ http.ResponseWriter }

func (w changedPolicy) WriteHeader(code int) {
	w.Header().Set("Continuity-UDP-Ports", "5444")
	w.ResponseWriter.WriteHeader(code)
}
func (s *roamServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodHead && r.URL.Path == "/packet" {
		s.heads.Add(1)
		if want := s.proto.Load(); want != 0 && int32(r.ProtoMajor) != want {
			w.WriteHeader(403)
			return
		}
		if s.changed.Load() {
			w = changedPolicy{w}
		}
	} else {
		s.attempts[r.ProtoMajor].Add(1)
		if s.silent[r.ProtoMajor].Load() {
			<-r.Context().Done()
			return
		}
		if s.closed[r.ProtoMajor].Load() {
			panic(http.ErrAbortHandler)
		}
	}
	s.Gateway.ServeHTTP(w, r)
}

type roamFixture struct {
	t                *testing.T
	ctx              context.Context
	goAway           context.CancelFunc
	controller       *Roaming
	dev              *net.Interface
	lab              *udpLab
	front            *roamServer
	wrong            *atomic.Bool
	strikes          *atomic.Int32
	udp              *net.UDPConn
	peer             netip.AddrPort
	appUDP           net.Conn
	origin, appTCP   *net.TCPConn
	tcpDone, udpDone chan struct{}
	seq              byte
	session          *udpSession
}

func newRoamFixture(t *testing.T, proto int32, blocked ...int32) *roamFixture {
	t.Helper()
	dev, err := net.InterfaceByName("lo0")
	if err != nil || dev.Flags&net.FlagLoopback == 0 {
		t.Skip("loopback unavailable")
	}
	dir := t.TempDir()
	server, device, other := filepath.Join(dir, "gateway"), filepath.Join(dir, "device"), filepath.Join(dir, "replacement")
	for _, p := range []string{server, device, other} {
		if err := identity.Generate(p, "127.0.0.1,::1"); err != nil {
			t.Fatal(err)
		}
	}
	cfg, pins, err := identity.Load(server, []string{device + ".pem"}, true)
	if err != nil {
		t.Fatal(err)
	}
	bad, _, err := identity.Load(other, []string{device + ".pem"}, true)
	if err != nil {
		t.Fatal(err)
	}
	var wrong atomic.Bool
	var strikes atomic.Int32
	good := cfg.Certificates[0]
	cfg.Certificates = nil
	cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if wrong.Load() {
			strikes.Add(1)
			return &bad.Certificates[0], nil
		}
		return &good, nil
	}
	tcp4, udp4 := pairedListener(t)
	port := tcp4.Addr().(*net.TCPAddr).Port
	tcp6, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback, Port: port})
	if err != nil {
		udp4.Close()
		t.Skip(err)
	}
	udp6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: port})
	if err != nil {
		tcp6.Close()
		udp4.Close()
		t.Skip(err)
	}
	var blockTCP atomic.Bool
	drop4, drop6 := &udpSwitch{PacketConn: udp4}, &udpSwitch{PacketConn: udp6}
	pair := link.Bindings{{TCP: gatedTCP{tcp4, &blockTCP}, UDP: drop4}, {TCP: gatedTCP{tcp6, &blockTCP}, UDP: drop6}}
	t.Cleanup(pair.Close)
	target, echo := listener(t), localUDP(t)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	t.Cleanup(cancel)
	l := &udpLab{v4: drop4, v6: drop6}
	p, err := (Device{Web: true, UDP: true, Limit: 2, TCPPorts: "8443", UDPPorts: "5443"}).policy()
	if err != nil {
		t.Fatal(err)
	}
	p.Dial = func(ctx context.Context, dst string) (exchange.Endpoint, error) {
		if dst != testTarget.String() {
			return nil, ErrDenied
		}
		l.tcpCalls.Add(1)
		return dialTCP(ctx, target.Addr().String())
	}
	p.DialUDP = func(dst netip.AddrPort) (*net.UDPConn, error) {
		if dst != testTarget {
			return nil, ErrDenied
		}
		l.calls.Add(1)
		return net.DialUDP("udp4", nil, echo.LocalAddr().(*net.UDPAddr))
	}
	l.gateway = NewGateway(ctx, map[identity.Pin]Policy{pins[0]: p})
	front := &roamServer{Gateway: l.gateway, blockTCP: &blockTCP}
	front.proto.Store(proto)
	for _, i := range blocked {
		front.closed[i].Store(true)
	}
	end := make(chan error, 1)
	go func() { end <- pair.Serve(ctx, cfg, front, nil) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-end:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("gateway shutdown")
		}
		l.gateway.Close()
	})
	cl := ClientConfig{Identity: device, ServerCertificate: server + ".pem", Remote: tcp4.Addr().String(), AlternateRemote: tcp6.Addr().String(), Interface: dev.Name, UDP: true}
	n, err := NewNative(ctx, NativeConfig{ClientConfig: cl, Managed: true, Extended: true, UDPStream: true})
	if err != nil {
		t.Fatal(err)
	}
	r := EnableRoaming(ctx, n)
	if r == nil {
		n.Close()
		t.Fatal("roaming unavailable")
	}
	t.Cleanup(r.Close)
	if err := r.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if l.calls.Load() != 0 || l.tcpCalls.Load() != 0 || n.uplink.Load() == nil {
		t.Fatal("grant caused application traffic or no uplink")
	}
	// Prove Prepare only uses the authenticated identity in memory.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	app, core := net.Pipe()
	sp := listener(t)
	accept := func(l *net.TCPListener) *net.TCPConn {
		t.Helper()
		l.SetDeadline(time.Now().Add(4 * time.Second))
		c, err := l.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	sock, err := net.DialTCP("tcp4", nil, sp.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sock.Close() })
	stream := accept(sp)
	f := &roamFixture{t: t, ctx: ctx, goAway: cancel, controller: r, dev: dev, lab: l, front: front, wrong: &wrong, strikes: &strikes, udp: echo, appUDP: app, appTCP: sock, tcpDone: make(chan struct{}), udpDone: make(chan struct{})}
	go func() { defer close(f.tcpDone); defer stream.Close(); r.TCP(ctx, stream, testTarget) }()
	go func() { defer close(f.udpDone); defer core.Close(); r.UDP(ctx, core, testTarget) }()
	t.Cleanup(func() {
		cancel()
		core.Close()
		app.Close()
		sock.Close()
		stream.Close()
		for _, ch := range []chan struct{}{f.tcpDone, f.udpDone} {
			select {
			case <-ch:
			case <-time.After(3 * time.Second):
				t.Error("flow leaked")
			}
		}
	})
	f.origin = accept(target)
	f.check("original")
	f.session = l.session()
	if f.session == nil {
		t.Fatal("no UDP session")
	}
	return f
}
func (f *roamFixture) check(name string) {
	t := f.t
	t.Helper()
	f.seq++
	msg := bytes.Repeat([]byte{f.seq, 0x2a, 0xbe, 0xff}, 128)
	begin := time.Now()
	d := begin.Add(3500 * time.Millisecond)
	f.appTCP.SetDeadline(d)
	f.origin.SetDeadline(d)
	f.appUDP.SetDeadline(d)
	f.udp.SetDeadline(d)
	if _, err := f.appTCP.Write(msg); err != nil {
		t.Fatal(name, "local TCP send", err)
	}
	if _, err := f.origin.Write(msg); err != nil {
		t.Fatal(name, "target TCP send", err)
	}
	var b [1024]byte
	respond := func() {
		t.Helper()
		if _, err := f.udp.WriteToUDPAddrPort(msg, f.peer); err != nil {
			t.Fatal(name, err)
		}
		if n, err := f.appUDP.Read(b[:]); err != nil || !bytes.Equal(b[:n], msg) {
			t.Fatal(name, "UDP downstream", err)
		}
	}
	// Replies must resume before any new client datagram is sent.
	if f.peer.IsValid() {
		respond()
	}
	if _, err := f.appUDP.Write(msg); err != nil {
		t.Fatal(name, "UDP send", err)
	}
	n, from, err := f.udp.ReadFromUDPAddrPort(b[:])
	if err != nil || !bytes.Equal(b[:n], msg) {
		t.Fatal(name, "UDP upstream", err)
	}
	if f.peer.IsValid() {
		if f.peer != from || f.session != f.lab.session() {
			t.Fatal("UDP session rebound")
		}
	} else {
		f.peer = from
		respond()
	}
	for i, x := range []net.Conn{f.appTCP, f.origin} {
		n, err := io.ReadFull(x, b[:len(msg)])
		if err != nil || !bytes.Equal(msg, b[:n]) {
			t.Fatal(name, "TCP direction", i, "length", n, err)
		}
	}
	if f.lab.tcpCalls.Load() != 1 || f.lab.calls.Load() != 1 {
		t.Fatal(name, "unexpected upstream dial")
	}
	t.Logf("%s epoch=%d H2/H3 operations=%d/%d elapsed=%v", name, f.lab.epoch(), f.front.attempts[2].Load(), f.front.attempts[3].Load(), time.Since(begin))
}
func (f *roamFixture) prepare(proto int32) *Native {
	t := f.t
	t.Helper()
	r := f.controller
	c := r.currentNative()
	ip := netip.MustParseAddrPort(c.config.AlternateRemote).Addr().String()
	f.front.proto.Store(proto)
	if err := r.Prepare(f.ctx, f.dev.Name, f.dev.Index, ip); err != nil {
		t.Fatal("prepare", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending == nil || r.currentNative() != c {
		t.Fatal("unexpected publication")
	}
	n := r.pending.n
	if n.config.Remote != c.config.AlternateRemote || n.config.AlternateRemote != c.config.Remote || n.tls != c.tls || n.udp.index != f.dev.Index || n.pool == c.pool || n.udp == c.udp || n.uplink.Load() == nil || n.ports().TCP.String() != "8443" || n.ports().UDP.String() != "5443" {
		t.Fatal("wrong candidate resources")
	}
	if n.uplink.Load().Preferred != int(3-proto) {
		t.Fatal("wrong grant path")
	}
	return n
}
func (f *roamFixture) commit(n *Native) { f.t.Helper(); f.commitEpoch(n, 1) }
func (f *roamFixture) commitEpoch(n *Native, advance uint64) {
	t := f.t
	t.Helper()
	r := f.controller
	initial, epoch := r.currentNative(), f.lab.epoch()
	before := time.Now()
	if err := r.Commit(); err != nil {
		t.Fatal("commit", err)
	}
	if r.currentNative() != n {
		t.Fatal("missing candidate")
	}
	deadline := time.NewTimer(8 * time.Second)
	defer deadline.Stop()
	for {
		f.session.mu.Lock()
		ok := f.session.epoch == epoch+advance && f.session.active != nil && f.session.active.ready.Load()
		f.session.mu.Unlock()
		if ok {
			break
		}
		select {
		case <-f.udpDone:
			t.Fatal("UDP ended")
		case <-deadline.C:
			t.Fatal("UDP did not reattach", epoch, f.lab.epoch())
		case <-time.After(time.Millisecond):
		}
	}
	if initial.udp.ctx.Err() == nil {
		t.Fatal("old pool kept alive")
	}
	t.Logf("commit to H2=%v attached after %v", n.uplink.Load().Preferred%2 == 1, time.Since(before))
}
func TestRoamLivePair(t *testing.T) {
	f := newRoamFixture(t, 2)
	r := f.controller
	initial := r.currentNative()
	for _, v := range []struct {
		ip, name string
		index    int
	}{
		{"::1", f.dev.Name, f.dev.Index + 1}, {"::1", "", f.dev.Index}, {"::1", f.dev.Name, 0}, {"127.0.0.2", f.dev.Name, f.dev.Index}, {"::ffff:127.0.0.1", f.dev.Name, f.dev.Index}, {"::1%lo0", f.dev.Name, f.dev.Index}, {"0:0:0:0:0:0:0:1", f.dev.Name, f.dev.Index},
	} {
		if err := r.Prepare(f.ctx, v.name, v.index, v.ip); !errors.Is(err, ErrDenied) {
			t.Fatal("accepted invalid interface or authority", err)
		}
	}
	f.wrong.Store(true)
	if err := r.Prepare(f.ctx, f.dev.Name, f.dev.Index, "::1"); err == nil || f.strikes.Load() == 0 {
		t.Fatal("accepted different identity")
	}
	f.wrong.Store(false)
	f.front.changed.Store(true)
	if err := r.Prepare(f.ctx, f.dev.Name, f.dev.Index, "::1"); err == nil || err.Error() != "replacement uplink or policy changed" {
		t.Fatal("changed permission", err)
	}
	f.front.changed.Store(false)
	f.front.proto.Store(9)
	if err := r.Prepare(f.ctx, f.dev.Name, f.dev.Index, "::1"); err == nil {
		t.Fatal("no valid route")
	}
	if r.currentNative() != initial || !errors.Is(r.Commit(), ErrDenied) {
		t.Fatal("failed stage activated")
	}
	f.check("rejected")
	for _, discard := range []string{"abort", "drift", "expiry"} {
		stage := f.prepare(3)
		if err := r.Prepare(f.ctx, f.dev.Name, f.dev.Index, "::1"); !errors.Is(err, ErrDenied) {
			t.Fatal("duplicate stage", err)
		}
		f.check("staged " + discard)
		r.mu.Lock()
		switch discard {
		case "drift":
			r.pending.index++
		case "expiry":
			r.pending.expires = time.Now().Add(-time.Second)
		}
		r.mu.Unlock()
		if discard == "abort" {
			r.Abort()
		}
		if !errors.Is(r.Commit(), ErrDenied) || r.currentNative() != initial || f.lab.epoch() != 0 {
			t.Fatal("bad commit", discard)
		}
		select {
		case <-stage.udp.ctx.Done():
		case <-time.After(time.Second):
			t.Fatal("discarded stage left open")
		}
	}
	for _, proto := range []int32{3, 2, 3} {
		n := f.prepare(proto)
		f.check(fmt.Sprintf("candidate H%d", proto))
		f.commit(n)
		f.check(fmt.Sprintf("active H%d", proto))
	}
}

func TestRoamLostProvenRoute(t *testing.T) {
	for _, proto := range []int32{2, 3} {
		t.Run(fmt.Sprintf("H%d", proto), func(t *testing.T) {
			f := newRoamFixture(t, 5-proto)
			n := f.prepare(proto)
			// Grant and admission are separate events. Drop the winning
			// protocol after successful Prepare. Other protocol stays usable.
			f.front.closed[proto].Store(true)
			f.front.proto.Store(0)
			f.commitEpoch(n, 2)
			f.check("lost proven carrier")
		})
	}
}
func TestRoamNoOldStandby(t *testing.T) {
	for _, proto := range []int32{2, 3} {
		t.Run(fmt.Sprintf("H%d", proto), func(t *testing.T) {
			f := newRoamFixture(t, proto, 5-proto)
			n := f.prepare(proto)
			f.front.closed[proto].Store(true)
			f.front.closed[5-proto].Store(false)
			f.front.proto.Store(0)
			f.commitEpoch(n, 2)
			f.check("no old standby")
		})
	}
}

func TestRoamQuietUntilPUT(t *testing.T) {
	for _, proto := range []int32{2, 3} {
		t.Run(fmt.Sprintf("H%d", proto), func(t *testing.T) {
			f := newRoamFixture(t, proto, 5-proto)
			n := f.prepare(proto)
			f.front.closed[proto].Store(true)
			f.front.closed[5-proto].Store(false)
			f.front.proto.Store(0)
			before := time.Now()
			f.commitEpoch(n, 2)
			p := []byte("depends on the application upload")
			f.appTCP.SetDeadline(before.Add(4 * time.Second))
			f.origin.SetDeadline(before.Add(4 * time.Second))
			if _, err := f.appTCP.Write(p); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(p))
			if _, err := io.ReadFull(f.origin, got); err != nil || !bytes.Equal(p, got) {
				t.Fatal("quiet cursor lost upload", err)
			}
			t.Logf("quiet request after %v", time.Since(before))
			f.check("after quiet")
		})
	}
}

type gatedTCP struct {
	net.Listener
	closed *atomic.Bool
}

func (g gatedTCP) Accept() (net.Conn, error) {
	for {
		c, e := g.Listener.Accept()
		if e != nil || !g.closed.Load() {
			return c, e
		}
		c.Close()
	}
}
func TestRoamActualOutage(t *testing.T) {
	f := newRoamFixture(t, 2, 3)
	f.front.closed[3].Store(false)
	mute := func(v bool) { f.lab.v4.mute.Store(v); f.lab.v6.mute.Store(v) }
	old := f.controller.currentNative()
	f.front.blockTCP.Store(true)
	mute(true)
	ctx, cancel := context.WithTimeout(f.ctx, 250*time.Millisecond)
	defer cancel()
	if err := f.controller.Prepare(ctx, f.dev.Name, f.dev.Index, "::1"); err == nil || f.controller.currentNative() != old {
		t.Fatal("activated dead candidate", err)
	}
	f.check("failed stage while H2 live")
	mute(false)
	n := f.prepare(3)
	f.commit(n)
	f.check("TCP listener down")
	f.front.blockTCP.Store(false)
	mute(true)
	n = f.prepare(2)
	f.commit(n)
	f.check("UDP packets dropped")
}
func TestRoamSilentGrant(t *testing.T) {
	for _, proto := range []int32{2, 3} {
		t.Run(fmt.Sprintf("H%d", proto), func(t *testing.T) {
			f := newRoamFixture(t, 5-proto)
			n := f.prepare(proto)
			f.front.silent[proto].Store(true)
			f.front.proto.Store(0)
			begin := time.Now()
			f.commitEpoch(n, 2)
			down := []byte("after a silent application path")
			f.origin.SetDeadline(begin.Add(17 * time.Second))
			f.appTCP.SetDeadline(begin.Add(17 * time.Second))
			if _, err := f.origin.Write(down); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(down))
			if _, err := io.ReadFull(f.appTCP, got); err != nil || !bytes.Equal(got, down) {
				t.Fatalf("empty response after %v, %v", time.Since(begin), err)
			}
			t.Logf("recovered in %v", time.Since(begin))
			f.check("after silence")
		})
	}
}
