package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
)

func startLab(t *testing.T, primary string, limit int) (*udpLab, *udpPool, *tls.Config, *net.UDPConn) {
	t.Helper()
	target := localUDP(t)
	l := setupUDPLimit(t, target.LocalAddr().(*net.UDPAddr), primary, limit)
	cfg, _, err := identity.Load(l.client.Identity, []string{l.client.ServerCertificate}, false)
	if err != nil {
		t.Fatal(err)
	}
	p := newUDPPool(t.Context(), cfg, "")
	t.Cleanup(p.close)
	return l, p, cfg, target
}

func TestUDPFirstPacket(t *testing.T) {
	for _, family := range []string{"v6", "v4"} {
		t.Run(family, func(t *testing.T) {
			l, p, cfg, target := startLab(t, family, 2)
			blocked := l.v6
			if family == "v4" {
				blocked = l.v4
			}
			blocked.mute.Store(true)
			ctx, cancel := context.WithTimeout(t.Context(), 9*time.Second)
			defer cancel()
			var first *udpLink
			for i := range 2 {
				start := time.Now()
				stats := udpStats{started: start}
				link, err := stats.open(ctx, cfg, l.client, p)
				if err != nil {
					t.Fatal(err)
				}
				defer link.close(false)
				p.mu.Lock()
				_, pending := p.paths[l.client.Remote]
				p.mu.Unlock()
				if pending {
					t.Fatal("losing handshake still running")
				}
				if !stats.initialAlternate || stats.openRetry || stats.setup <= 0 || !stats.alternate || !stats.resumable || link.remote != l.client.AlternateRemote {
					t.Fatal("wrong path")
				}
				if first != nil && (link.conn != first.conn || link.handle == first.handle) {
					t.Fatal("expected isolated sessions on one connection")
				}
				first = link
				if err := link.sender.send(append(udpHeader(nil, testTarget), byte(90+i))); err != nil {
					t.Fatal(err)
				}
				var b [32]byte
				target.SetReadDeadline(time.Now().Add(time.Second))
				n, src, err := target.ReadFromUDP(b[:])
				if err != nil || n != 1 || b[0] != byte(90+i) {
					t.Fatal("delivery", n, err)
				}
				if _, err := target.WriteToUDP(b[:n], src); err != nil {
					t.Fatal(err)
				}
				packet, err := link.stream.ReceiveDatagram(ctx)
				if err != nil {
					t.Fatal(err)
				}
				addr, payload, ok := parseUDP(packet)
				if !ok || addr != testTarget || len(payload) != 1 || payload[0] != byte(90+i) {
					t.Fatal("wrong reply")
				}
				elapsed := time.Since(start)
				t.Logf("blocked %s, flow %d, first echo %s", family, i+1, elapsed)
				if elapsed > time.Second {
					t.Fatal("blocked address delayed first packet")
				}
				if i == 1 && elapsed >= udpHeadStart {
					t.Fatal("warm flow waited for blocked address")
				}
			}
			if l.calls.Load() != 2 {
				t.Fatal("unexpected socket count")
			}
		})
	}
}

// Lose only the initial response, after the gateway has accepted the
// request. With a single quota slot, an unrelated retry would get a 429.
func TestUDPLostOpeningResponse(t *testing.T) {
	l, p, cfg, target := startLab(t, "v6", 1)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	if _, err := p.acquire(ctx, l.client.Remote); err != nil {
		t.Fatal(err)
	}
	l.v6.dropReplies.Store(true)
	stats := udpStats{started: time.Now()}
	var link *udpLink
	var err error
	done := make(chan struct{})
	go func() { defer close(done); link, err = stats.open(ctx, cfg, l.client, p) }()
	var admitted *udpSession
	for admitted == nil && time.Since(stats.started) < 400*time.Millisecond {
		admitted = l.session()
		time.Sleep(time.Millisecond)
	}
	<-done
	if admitted == nil || admitted != l.session() {
		t.Fatal("initial admission did not survive reply loss")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer link.close(false)
	if !stats.initialAlternate || !stats.openRetry || !stats.alternate || !stats.resumable {
		t.Fatal("no resumable failover")
	}
	u := l.session()
	if u == nil {
		t.Fatal("expected one server slot")
	}
	u.mu.Lock()
	retried := u.retried && u.opening != "" && u.epoch == 0
	u.mu.Unlock()
	if !retried {
		t.Fatal("no opening retry")
	}
	l.gateway.mu.Lock()
	var found bool
	for k, v := range l.gateway.udp {
		if k.id == link.handle && v == u {
			found = true
		}
	}
	closed := len(l.gateway.closed)
	l.gateway.mu.Unlock()
	if !found || closed != 0 {
		t.Fatal("created second session")
	}
	if err := link.sender.send(append(udpHeader(nil, testTarget), 41)); err != nil {
		t.Fatal(err)
	}
	target.SetReadDeadline(time.Now().Add(time.Second))
	var b [8]byte
	n, _, err := target.ReadFromUDP(b[:])
	if err != nil || n != 1 || b[0] != 41 || l.calls.Load() != 1 {
		t.Fatal("retry delivery", err)
	}
	t.Logf("recovered through other family with one slot after %v", time.Since(stats.started))
}

func TestUDPOpeningPolicy(t *testing.T) {
	nonce := strings.Repeat("a", 32)
	hdr := func(id string) http.Header {
		h := make(http.Header)
		h.Set(sessionHeader, "new")
		h.Set(openHeader, id)
		return h
	}
	for _, bad := range []string{"", nonce, nonce + ".2", nonce + ".00", strings.ToUpper(nonce) + ".0", "short.1"} {
		if _, _, ok := udpOpening(hdr(bad), "new"); ok {
			t.Fatal("accepted invalid opening", bad)
		}
	}
	dup := hdr(nonce + ".0")
	dup.Add(openHeader, nonce+".1")
	if _, _, ok := udpOpening(dup, "new"); ok {
		t.Fatal("accepted duplicate headers")
	}
	for _, session := range []string{"", nonce} {
		if _, _, ok := udpOpening(hdr(nonce+".0"), session); ok {
			t.Fatal("accepted opening on legacy or resume")
		}
	}
	g := NewGateway(t.Context(), map[identity.Pin]Policy{{1}: {Limit: 1}, {2}: {Limit: 1}})
	defer g.Close()
	bind := func(device byte, attempt string, want int) (*udpSession, string) {
		t.Helper()
		u, id, code := g.bindUDP(identity.Pin{device}, Policy{Limit: 1}, hdr(nonce+attempt), &udpAttachment{stop: func() {}})
		if code != want {
			t.Fatalf("device %d attempt %s got %d, want %d", device, attempt, code, want)
		}
		return u, id
	}
	u, id := bind(1, ".0", 200)
	bind(1, ".0", 409)
	other, otherID := bind(2, ".1", 200)
	if u == other || id == otherID {
		t.Fatal("cross-device collision")
	}
	bind(2, ".0", 409)
	bind(2, ".1", 409)
	replacement, resumed := bind(1, ".1", 200)
	if u != replacement || id != resumed {
		t.Fatal("lost opening identity")
	}
	bind(1, ".1", 409)
	u.cancel()
	deadline := time.Now().Add(time.Second)
	for {
		g.mu.Lock()
		_, ok := g.closed[key{identity.Pin{1}, "udp/" + nonce}]
		g.mu.Unlock()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("expired opening missing")
		}
		time.Sleep(time.Millisecond)
	}
	bind(1, ".0", 410)
	bind(1, ".1", 410)
	live, _ := bind(3, ".0", 200)
	live.mu.Lock()
	live.used = true
	live.mu.Unlock()
	bind(3, ".1", 409)
}

func TestUDPNoAlternateOnRejection(t *testing.T) {
	l, p, cfg, _ := startLab(t, "v4", 1)
	ctx := t.Context()
	var stats udpStats
	link, err := stats.open(ctx, cfg, l.client, p)
	if err != nil {
		t.Fatal(err)
	}
	defer link.close(false)
	if _, err = stats.open(ctx, cfg, l.client, p); !errors.Is(err, ErrDenied) {
		t.Fatal("not denied", err)
	}
	if l.v6.writes.Load() != 0 || l.session() == nil {
		t.Fatal("tried alternate after rejection")
	}
}

func TestUDPSingleReachableRecovery(t *testing.T) {
	t.Run("dual", func(t *testing.T) { testUDPRecovery(t, true) })
	t.Run("single", func(t *testing.T) { testUDPRecovery(t, false) })
}
func testUDPRecovery(t *testing.T, dual bool) {
	l, p, cfg, target := startLab(t, "v6", 1)
	client := l.client
	if dual {
		l.v6.mute.Store(true)
	} else {
		client.AlternateRemote = ""
	}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	var c udpClient
	c.pool = p
	stats := udpStats{started: time.Now()}
	link, err := stats.open(ctx, cfg, client, p)
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	done := make(chan int, 1)
	go func() {
		n, _, _ := c.maintain(ctx, client, link, func() { close(ready) })
		done <- n
	}()
	<-ready
	send := func(link *udpLink) string {
		t.Helper()
		if err := link.sender.send(append(udpHeader(nil, testTarget), 1)); err != nil {
			t.Fatal(err)
		}
		target.SetReadDeadline(time.Now().Add(time.Second))
		var b [16]byte
		n, from, err := target.ReadFromUDP(b[:])
		if err != nil || n != 1 || b[0] != 1 {
			t.Fatal("lost packet", err)
		}
		return from.String()
	}
	src := send(link)
	start := time.Now()
	link.conn.CloseWithError(0, "")
	for {
		next := c.current.Load()
		if next != nil && next != link {
			if next.remote != link.remote || next.handle != link.handle || send(next) != src || l.calls.Load() != 1 {
				t.Fatal("lost destination socket")
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("did not recover")
		case <-time.After(time.Millisecond):
		}
	}
	elapsed := time.Since(start)
	t.Logf("one reachable address, restored after %v", elapsed)
	if elapsed > time.Second {
		t.Error("blocked address delayed recovery")
	}
	cancel()
	select {
	case n := <-done:
		if n != 1 {
			t.Fatal("unexpected recovery count", n)
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown timeout")
	}
}

// A lost resume response must never reset the epoch to the old value.
// The next request should take over the exact same destination socket.
func TestUDPLostResumeResponse(t *testing.T) {
	l, p, cfg, target := startLab(t, "v6", 1)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	stats := udpStats{started: time.Now()}
	original, err := stats.open(ctx, cfg, l.client, p)
	if err != nil {
		t.Fatal(err)
	}
	defer original.close(false)
	send := func(link *udpLink) string {
		t.Helper()
		if err := link.sender.send(append(udpHeader(nil, testTarget), 7)); err != nil {
			t.Fatal(err)
		}
		target.SetReadDeadline(time.Now().Add(time.Second))
		var b [8]byte
		n, from, err := target.ReadFromUDP(b[:])
		if err != nil || n != 1 || b[0] != 7 {
			t.Fatal("delivery failed", err)
		}
		return from.String()
	}
	before := send(original)
	if _, err = p.acquire(ctx, l.client.AlternateRemote); err != nil {
		t.Fatal(err)
	}
	l.v4.dropReplies.Store(true)
	done := make(chan struct{})
	var resumed *udpLink
	go func() { defer close(done); resumed, err = p.openSession(ctx, l.client, original, nil) }()
	deadline := time.Now().Add(400 * time.Millisecond)
	for l.epoch() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	first := l.epoch()
	<-done
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.close(false)
	if first != 1 || l.epoch() != 2 || resumed.epoch != 2 || resumed.handle != original.handle || resumed.remote != original.remote {
		t.Fatal("lost resume did not advance both epochs", first, l.epoch())
	}
	if before != send(resumed) || l.calls.Load() != 1 {
		t.Fatal("resume changed upstream socket")
	}
}
