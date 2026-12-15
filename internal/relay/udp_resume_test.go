package relay

import (
	"bytes"
	"errors"
	"github.com/Mergemat/continuity/internal/identity"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Drop packets in both directions without returning socket errors.
type udpSwitch struct {
	net.PacketConn
	writeMu     sync.Mutex
	sentBytes   uint64 // bytes admitted before a synchronized mute, including delayed writes
	mute        atomic.Bool
	dropReplies atomic.Bool
	writes      atomic.Int64
	delay       atomic.Int64
}

func (s *udpSwitch) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, src, err := s.PacketConn.ReadFrom(p)
		if err != nil || !s.mute.Load() {
			return n, src, err
		}
	}
}
func (s *udpSwitch) WriteTo(p []byte, dst net.Addr) (int, error) {
	s.writeMu.Lock()
	if s.mute.Load() || s.dropReplies.Load() {
		s.writeMu.Unlock()
		return len(p), nil
	}
	s.sentBytes += uint64(len(p))
	s.writeMu.Unlock()
	s.writes.Add(1)
	if d := time.Duration(s.delay.Load()); d > 0 {
		data := bytes.Clone(p)
		time.AfterFunc(d, func() { s.PacketConn.WriteTo(data, dst) })
		return len(p), nil
	}
	return s.PacketConn.WriteTo(p, dst)
}

func (l *udpLab) session() *udpSession {
	l.gateway.mu.Lock()
	defer l.gateway.mu.Unlock()
	if len(l.gateway.udp) == 1 {
		for _, u := range l.gateway.udp {
			return u
		}
	}
	return nil
}
func (l *udpLab) epoch() uint64 {
	u := l.session()
	if u == nil {
		return ^uint64(0)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.epoch
}

func TestUDPSwitch(t *testing.T) { testUDPSwitch(t, "") }

func testUDPSwitch(t *testing.T, device string) {
	target := localUDP(t)
	l := setupUDP(t, target.LocalAddr().(*net.UDPAddr), "v6", func(c *ClientConfig) { c.Interface = device })
	control, relay := l.associate(t, 0)
	c := localUDP(t)
	var src netip.AddrPort
	var buf [4096]byte
	roundtrip := func(i byte, limit time.Duration) {
		t.Helper()
		start := time.Now()
		for time.Since(start) < limit {
			b := append(udpHeader(nil, testTarget), i)
			if _, err := c.WriteToUDP(b, relay); err != nil {
				t.Fatal(err)
			}
			target.SetReadDeadline(time.Now().Add(35 * time.Millisecond))
			n, from, err := target.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				continue
			}
			if n != 1 || buf[0] != i {
				t.Fatal("delayed or invalid packet")
			}
			if src.IsValid() && from != src {
				t.Fatal("upstream address changed")
			}
			src = from
			if _, err := target.WriteToUDPAddrPort(buf[:n], from); err != nil {
				t.Fatal(err)
			}
			c.SetReadDeadline(time.Now().Add(60 * time.Millisecond))
			n, _, err = c.ReadFromUDP(buf[:])
			if err == nil && bytes.Equal(buf[:n], b) {
				t.Logf("roundtrip %d after %s, epoch %d", i, time.Since(start), l.epoch())
				return
			}
		}
		t.Fatal("no reply after switch", i)
	}
	roundtrip(0, time.Second)
	l.v6.mute.Store(true)
	roundtrip(1, 4*time.Second)
	if l.epoch() != 1 {
		t.Fatal("no family switch")
	}
	l.v6.mute.Store(false)
	l.v4.mute.Store(true)
	roundtrip(2, 4*time.Second)
	if l.epoch() != 2 || l.calls.Load() != 1 {
		t.Fatal("failed return")
	}
	l.v4.mute.Store(false)
	u := l.session()
	u.mu.Lock()
	u.active.stop()
	u.mu.Unlock()
	deadline := time.Now().Add(time.Second)
	for l.epoch() != 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if l.epoch() != 3 {
		t.Fatal("failed to recover closed request")
	}
	roundtrip(3, time.Second)
	control.Close()
	deadline = time.Now().Add(time.Second)
	for l.session() != nil && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if l.session() != nil {
		t.Fatal("normal close retained association")
	}
}

func TestUDPResumeAuthorization(t *testing.T) {
	target := localUDP(t)
	l := setupUDP(t, target.LocalAddr().(*net.UDPAddr), "v4")
	owner, _, err := identity.Load(l.client.Identity, []string{l.client.ServerCertificate}, false)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := identity.Load(filepath.Join(filepath.Dir(l.client.Identity), "allowed"), []string{l.client.ServerCertificate}, false)
	if err != nil {
		t.Fatal(err)
	}
	start, err := openUDP(t.Context(), owner, l.client.Remote, "new", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	defer start.conn.CloseWithError(0, "")
	id := start.handle
	if !validHandle(id) {
		t.Fatal("no handle")
	}
	if link, err := openUDP(t.Context(), other, l.client.AlternateRemote, id, 1, ""); !errors.Is(err, ErrDenied) {
		if link != nil {
			link.conn.CloseWithError(0, "")
		}
		t.Fatal("foreign attachment was not rejected by gateway", err)
	}
	if l.epoch() != 0 {
		t.Fatal("other authorized device changed session")
	}
	u := l.session()
	u.mu.Lock()
	old := u.active
	u.mu.Unlock()
	next, err := openUDP(t.Context(), owner, l.client.AlternateRemote, id, 2, "")
	if err != nil {
		t.Fatal(err)
	}
	defer next.conn.CloseWithError(0, "")
	for _, epoch := range []uint64{1, 2} {
		if link, err := openUDP(t.Context(), owner, l.client.Remote, id, epoch, ""); !errors.Is(err, ErrDenied) {
			if link != nil {
				link.conn.CloseWithError(0, "")
			}
			t.Fatal("stale epoch was not rejected", err)
		}
	}
	u.forward(old, testTarget, []byte{1})
	u.detach(old, false)
	if l.calls.Load() != 0 || l.epoch() != 2 || u.ctx.Err() != nil {
		t.Fatal("stale request affected active association")
	}
	if err := next.sender.send(append(udpHeader(nil, testTarget), 2)); err != nil {
		t.Fatal(err)
	}
	target.SetReadDeadline(time.Now().Add(time.Second))
	var b [64]byte
	if n, _, err := target.ReadFromUDP(b[:]); err != nil || n != 1 || b[0] != 2 {
		t.Fatal("current path not usable", err)
	}
	next.conn.CloseWithError(0, "")
	deadline := time.Now().Add(time.Second)
	for {
		u.mu.Lock()
		detached := u.active == nil && u.grace != nil
		if detached {
			u.grace.Reset(time.Millisecond)
		}
		u.mu.Unlock()
		if detached {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no detached grace period")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-u.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("orphan not retired")
	}
	if link, err := openUDP(t.Context(), owner, l.client.Remote, id, 3, ""); !errors.Is(err, ErrDenied) {
		if link != nil {
			link.conn.CloseWithError(0, "")
		}
		t.Fatal("expired handle reopened", err)
	}
}

func TestUDPResumeHeaders(t *testing.T) {
	id := strings.Repeat("a", 32)
	for _, h := range []http.Header{
		{sessionHeader: {"new", "new"}}, {epochHeader: {"1"}}, {sessionHeader: {"new"}, epochHeader: {"1"}},
		{sessionHeader: {id}}, {sessionHeader: {id}, epochHeader: {"0"}}, {sessionHeader: {id}, epochHeader: {"1", "2"}},
		{sessionHeader: {"?"}, epochHeader: {"1"}}, {sessionHeader: {id}, epochHeader: {"18446744073709551616"}},
	} {
		canonical := http.Header{}
		for k, vs := range h {
			for _, v := range vs {
				canonical.Add(k, v)
			}
		}
		if _, _, ok := udpRequest(canonical); ok {
			t.Fatal("accepted invalid header")
		}
	}
}

func TestUDPShortInterruption(t *testing.T) {
	t.Parallel()
	target := localUDP(t)
	l := setupUDP(t, target.LocalAddr().(*net.UDPAddr), "v4")
	// Pin only the opening to IPv4. A slow primary handshake can otherwise
	// race IPv6 before this test has even injected the interruption.
	l.v6.mute.Store(true)
	_, relay := l.associate(t, 0)
	initial := l.session()
	if initial == nil {
		t.Fatal("missing initial session")
	}
	l.v6.mute.Store(false)
	c := localUDP(t)
	packet := append(udpHeader(nil, testTarget), 1)
	l.v4.mute.Store(true)
	start := time.Now()
	for time.Since(start) < 1800*time.Millisecond {
		if time.Since(start) > 220*time.Millisecond {
			l.v4.mute.Store(false)
		}
		if _, err := c.WriteToUDP(packet, relay); err != nil {
			t.Fatal(err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	// The destination did not send any reply. A healthy outer connection
	// must not be abandoned just because the application is one-way.
	// A late handshake on the alternate socket is not a session handover.
	if same, epoch, dials := l.session() == initial, l.epoch(), l.calls.Load(); !same || epoch != 0 || dials != 1 {
		t.Fatalf("false failover: same session=%t epoch=%d upstream dials=%d", same, epoch, dials)
	}
}

func TestUDPBothDown(t *testing.T) {
	t.Parallel()
	target := localUDP(t)
	l := setupUDP(t, target.LocalAddr().(*net.UDPAddr), "v6")
	control, relay := l.associate(t, 0)
	c := localUDP(t)
	packet := append(udpHeader(nil, testTarget), 1)
	if _, err := c.WriteToUDP(packet, relay); err != nil {
		t.Fatal(err)
	}
	target.SetReadDeadline(time.Now().Add(time.Second))
	var buf [64]byte
	if _, _, err := target.ReadFromUDP(buf[:]); err != nil {
		t.Fatal(err)
	}
	l.v4.mute.Store(true)
	l.v6.mute.Store(true)
	start := time.Now()
	for range 15 {
		if _, err := c.WriteToUDP(packet, relay); err != nil {
			t.Fatal(err)
		}
		time.Sleep(40 * time.Millisecond)
	}
	control.SetReadDeadline(start.Add(10 * time.Second))
	if _, err := control.Read(buf[:]); err == nil {
		t.Fatal("unexpected control data")
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("did not bound retries")
	}
	if time.Since(start) < 5*time.Second || l.calls.Load() != 1 {
		t.Fatal("did not retry both paths or repeated dial")
	}
}
