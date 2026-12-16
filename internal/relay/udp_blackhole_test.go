package relay

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/link"
)

// Drop writes after the handshake, without EOF, reset, or backpressure.
// A fresh TCP dial is healthy. The fault affects only this test connection.
type silentH2Conn struct {
	net.Conn
	mute    atomic.Bool
	dropped atomic.Int32
	closed  atomic.Bool
}

func (c *silentH2Conn) Write(b []byte) (int, error) {
	if c.mute.Load() {
		c.dropped.Add(1)
		return len(b), nil
	}
	return c.Conn.Write(b)
}

func (c *silentH2Conn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// CONTINUITY_UDP_BLACKHOLE=1 go test -v -run '^TestUDPH2Blackhole$' ./internal/relay
func TestUDPH2Blackhole(t *testing.T) {
	if os.Getenv("CONTINUITY_UDP_BLACKHOLE") != "1" {
		t.Skip("opt in to real probe and resume timers")
	}
	for _, mode := range []string{"no-reply", "reply-then-loss", "h2-only", "active-alternate", "quiet-alternate", "cold-alternate"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			testUDPH2Blackhole(t, mode)
		})
	}
}

// A definite connection close must not pay the entire three-second
// QUIC dial timeout when only HTTP/2 is available.
func TestUDPH2Close(t *testing.T) {
	testUDPH2Blackhole(t, "h2-close")
}

func testUDPH2Blackhole(t *testing.T, mode string) {
	l := newH2UDPLab(t)
	limit := 7 * time.Second
	cfg := l.client
	dual := mode == "active-alternate" || mode == "quiet-alternate" || mode == "cold-alternate"
	if dual {
		// The TCP test dialer below maps this primary to the H2 lab.
		// Only the other family offers a usable HTTP/3 endpoint.
		silent, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
		if err != nil {
			t.Skip("IPv6 loopback unavailable")
		}
		defer silent.Close()
		cfg.Remote, cfg.AlternateRemote = silent.LocalAddr().String(), cfg.Remote
	}
	closed := mode == "h2-close"
	h2Only := mode == "h2-only" || closed
	if h2Only {
		limit = 6500 * time.Millisecond
		if closed {
			limit = 2500 * time.Millisecond
		}
		// A bound, unread local socket silently absorbs QUIC handshakes.
		cfg.Remote = localUDP(t).LocalAddr().String()
	}
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	paths, err := link.NewPool(ctx, l.h3.cfg, new(net.Dialer), cfg.Remote, cfg.Remote, cfg.AlternateRemote)
	if err != nil {
		t.Fatal(err)
	}
	defer paths.Close()
	if dual {
		paths.H2Transport(cfg.AlternateRemote).(*http.Transport).DialContext = func(context.Context, string, string) (net.Conn, error) { return nil, ErrDenied }
	}
	first := &silentH2Conn{}
	var dials atomic.Int32
	tr := paths.H2Transport(cfg.Remote).(*http.Transport)
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		// The shared gateway fixture exposes separate loopback TCP
		// and UDP ports with the same pinned certificate.
		if addr != cfg.Remote {
			return nil, ErrDenied
		}
		c, err := new(net.Dialer).DialContext(ctx, "tcp4", strings.TrimPrefix(l.url, "https://"))
		if err != nil {
			return nil, err
		}
		if dials.Add(1) == 1 {
			first.Conn = c
			return first, nil
		}
		return c, nil
	}
	p := l.h3
	p.pinned, p.preferH2 = paths, true
	initial, err := p.openSession(ctx, cfg, nil, &udpStats{})
	if err != nil || initial == nil || initial.h2 == nil {
		t.Fatal("initial HTTP/2 attachment", err)
	}
	if dual && mode != "cold-alternate" {
		if _, err := p.acquire(ctx, cfg.AlternateRemote); err != nil {
			t.Fatal(err)
		}
	}
	session := l.session()
	if session == nil {
		t.Fatal("missing gateway session")
	}
	reply := make(chan byte, 1)
	c := &udpClient{pool: p, receive: func(src netip.AddrPort, b []byte) error {
		if src != testTarget || len(b) != 1 {
			return ErrDenied
		}
		select {
		case reply <- b[0]:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}}
	ready, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		c.maintain(ctx, cfg, initial, func() { close(ready) })
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("flow shutdown stuck")
		}
	}()
	<-ready
	send := func(value byte) {
		t.Helper()
		active := c.current.Load()
		if active == nil {
			t.Fatal("no attached carrier")
		}
		if err := active.sender.send(append(udpHeader(nil, testTarget), value)); err != nil {
			t.Fatal(err)
		}
		c.noteSent(active)
	}
	send(1)
	var buf [16]byte
	l.target.SetDeadline(time.Now().Add(2 * time.Second))
	n, peer, err := l.target.ReadFromUDPAddrPort(buf[:])
	if err != nil || n != 1 || buf[0] != 1 {
		t.Fatal("initial payload", err)
	}
	checkReply := func(value byte) {
		t.Helper()
		l.target.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := l.target.WriteToUDPAddrPort([]byte{value}, peer); err != nil {
			t.Fatal(err)
		}
		select {
		case v := <-reply:
			if v != value {
				t.Fatal("wrong reply", v)
			}
		case <-time.After(time.Second):
			t.Fatal("missing reply", value)
		}
	}
	if mode == "reply-then-loss" {
		// The first reply and the next (lost) request fall in the same
		// sampling interval. No further traffic can trigger a probe.
		checkReply(2)
		for c.received.Load() == 0 && ctx.Err() == nil {
			time.Sleep(time.Millisecond)
		}
	}
	start := time.Now()
	if closed {
		if err := first.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		first.mute.Store(true)
		send(3)
	}
	defer func() {
		t.Logf("elapsed=%s sent=%d received=%d dropped_writes=%d closed=%t dials=%d", time.Since(start), c.sent.Load(), c.received.Load(), first.dropped.Load(), first.closed.Load(), dials.Load())
	}()
	extra := false
	for {
		if current := c.current.Load(); current != nil && current != initial {
			if (current.h2 != nil) != h2Only || current.handle != initial.handle || current.epoch <= initial.epoch || l.session() != session {
				t.Fatal("wrong carrier or session after recovery")
			}
			if dual && (current.remote != cfg.AlternateRemote || initial.otherReady != (mode == "active-alternate")) {
				t.Fatal("unexpected early handover", initial.otherReady)
			}
			break
		}
		if (mode == "active-alternate" || mode == "cold-alternate") && !extra && time.Since(start) >= 1500*time.Millisecond {
			send(3)
			extra = true
		}
		select {
		case <-done:
			t.Fatal("flow ended before recovery")
		case <-ctx.Done():
			t.Fatal("recovery timed out")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if !closed && first.dropped.Load() == 0 || h2Only && dials.Load() < 2 {
		t.Fatal("missing transport fault or redial")
	}
	send(4)
	l.target.SetDeadline(time.Now().Add(time.Second))
	n, after, err := l.target.ReadFromUDPAddrPort(buf[:])
	if err != nil || n != 1 || buf[0] != 4 || peer != after || l.calls.Load() != 1 {
		t.Fatal("did not resume original socket", err)
	}
	checkReply(5)
}
