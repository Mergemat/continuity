package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/ports"
)

func loopback(t *testing.T) int {
	t.Helper()
	dev, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	return dev.Index
}

func TestHandoff(t *testing.T) {
	index := loopback(t)
	f := newFixture(t, 8, nil)
	client := f.client
	m := Manage(t.Context(), client)
	defer m.Close()
	prepare := func() error { return m.Prepare(t.Context(), "lo0", index, "127.0.0.1") }
	if prepare() == nil || m.Commit() == nil {
		t.Fatal("accepted change before first authorization")
	}
	f.check(t)
	for _, ip := range []string{"::1", "127.0.0.2", "127.0.0.1:443", "::ffff:127.0.0.1", "localhost"} {
		if m.Prepare(t.Context(), "lo0", index, ip) == nil {
			t.Fatal("accepted unconfigured address")
		}
	}
	if m.Prepare(t.Context(), "lo0", index+1, "127.0.0.1") == nil || f.handshakes.Load() != 1 {
		t.Fatal("dialed invalid target")
	}
	a := startFlow(t.Context(), m, false)
	defer a.Close()
	if err := roundTrip(a, 64); err != nil {
		t.Fatal(err)
	}
	if err := prepare(); err != nil {
		t.Fatal(err)
	}
	if m.active.Load() != client || prepare() == nil {
		t.Fatal("staged path leaked or stacked")
	}
	if err := roundTrip(a, 100); err != nil {
		t.Fatal(err)
	}
	m.Abort()
	if m.Commit() == nil || m.active.Load() != client {
		t.Fatal("committed an aborted candidate")
	}
	if err := roundTrip(a, 128); err != nil {
		t.Fatal(err)
	}
	if err := prepare(); err != nil {
		t.Fatal(err)
	}
	if err := m.Commit(); err != nil {
		t.Fatal(err)
	}
	if m.active.Load() == client || client.flow.ctx.Err() == nil || m.Commit() == nil {
		t.Fatal("handoff was not atomic")
	}
	if err := m.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	b := startFlow(t.Context(), m, true)
	defer b.Close()
	if err := roundTrip(b, 2048); err != nil {
		t.Fatal(err)
	}
	if f.handshakes.Load() != 3 || f.dials.Load() != 2 {
		t.Fatalf("handshakes=%d dials=%d", f.handshakes.Load(), f.dials.Load())
	}
}

func TestHandoffRejectsChangedGrantOrExpiredPath(t *testing.T) {
	index := loopback(t)
	f := newFixture(t, 6, nil)
	f.check(t)
	m := Manage(t.Context(), f.client)
	defer m.Close()
	prepare := func() error { return m.Prepare(t.Context(), "lo0", index, "127.0.0.1") }
	// Simulate an original grant that differs from the proposed gateway's.
	first := f.client.grant.Load()
	other, err := ports.Parse("8443", "")
	if err != nil {
		t.Fatal(err)
	}
	f.client.grant.Store(&other)
	if prepare() == nil || m.Commit() == nil {
		t.Fatal("accepted changed permissions")
	}
	f.client.grant.Store(first)
	for _, mode := range []string{"expired", "index", "closed", "lease"} {
		if err := prepare(); err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		p := m.pending
		switch mode {
		case "expired":
			p.expires = time.Now().Add(-time.Second)
		case "index":
			p.next.flow.index++
		case "closed":
			p.next.flow.live.h.Close()
		case "lease":
			p.timer.Reset(time.Millisecond)
		}
		m.mu.Unlock()
		if mode == "lease" {
			select {
			case <-p.next.flow.ctx.Done():
			case <-time.After(time.Second):
				t.Fatal("candidate did not expire")
			}
		}
		if m.Commit() == nil || m.active.Load() != f.client {
			t.Fatal("bad commit", mode)
		}
		if err := m.Check(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHandoffKeepsServingDuringAuthentication(t *testing.T) {
	index := loopback(t)
	var handshakes atomic.Int32
	arriving, release := make(chan struct{}), make(chan struct{})
	f := fixtureWithHello(t, listenTest(t), 8, nil, func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if handshakes.Add(1) == 2 {
			close(arriving)
			select {
			case <-release:
			case <-hello.Context().Done():
			}
			return nil, errors.New("declined")
		}
		return nil, nil
	})
	m := Manage(t.Context(), f.client)
	defer m.Close()
	f.check(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.Prepare(ctx, "lo0", index, "127.0.0.1") }()
	select {
	case <-arriving:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	c := startFlow(ctx, m, false)
	defer c.Close()
	if err := roundTrip(c, 4096); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err == nil || m.Commit() == nil {
		t.Fatal("accepted a failed handshake")
	}
	if err := roundTrip(c, 512); err != nil {
		t.Fatal(err)
	}
}

// Both pinned addresses use the same port. A failed IPv6 prepare must not
// quietly authenticate the reachable IPv4 address and claim IPv6 worked.
func TestHandoffAddressFamily(t *testing.T) {
	index := loopback(t)
	v4 := listenTest(t)
	port := v4.Addr().(*net.TCPAddr).Port
	v6, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback, Port: port})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	t.Cleanup(func() { v6.Close() })
	dir := t.TempDir()
	device, server := filepath.Join(dir, "device"), filepath.Join(dir, "server")
	for _, name := range []string{device, server} {
		if err := identity.Generate(name, "127.0.0.1,::1"); err != nil {
			t.Fatal(err)
		}
	}
	cfg, pins, err := identity.Load(server, []string{device + ".pem"}, true)
	if err != nil {
		t.Fatal(err)
	}
	policySet := map[identity.Pin]policy{pins[0]: {UDP: true, limit: 8}}
	launch := func(l net.Listener) func() {
		ctx, stop := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- serveGateway(ctx, cfg, l, policySet, echoDial, nil) }()
		finish := func() {
			stop()
			if e := <-done; e != nil {
				t.Error(e)
			}
		}
		finish = sync.OnceFunc(finish)
		t.Cleanup(finish)
		return finish
	}
	launch(v4)
	stop6 := launch(v6)
	n, err := NewNative(t.Context(), NativeConfig{Identity: device, ServerCertificate: server + ".pem", Remote: v4.Addr().String(), AlternateRemote: v6.Addr().String(), Interface: "lo0", UDP: true})
	if err != nil {
		t.Fatal(err)
	}
	m := Manage(t.Context(), n)
	defer m.Close()
	if err := m.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"::1", "127.0.0.1"} {
		if err := m.Prepare(t.Context(), "lo0", index, target); err != nil {
			t.Fatal(err)
		}
		if err := m.Commit(); err != nil {
			t.Fatal(err)
		}
		if m.active.Load().flow.live.addr != netip.AddrPortFrom(netip.MustParseAddr(target), uint16(port)).String() {
			t.Fatal("wrong address")
		}
		c := startFlow(t.Context(), m, false)
		err := roundTrip(c, 4096)
		c.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	stop6()
	if m.Prepare(t.Context(), "lo0", index, "::1") == nil || m.Commit() == nil {
		t.Fatal("silently fell back to IPv4")
	}
	if err := m.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
}
