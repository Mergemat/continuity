package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
	"github.com/Mergemat/continuity/internal/ports"
)

// The gateway has accepted the attachment but the uplink disappears
// before the client learns its handle or epoch.
type heldUDPReply struct {
	http.ResponseWriter
	entered chan struct{}
	ctx     context.Context
}

func (h heldUDPReply) Unwrap() http.ResponseWriter { return h.ResponseWriter }
func (h heldUDPReply) WriteHeader(status int) {
	if status == http.StatusOK {
		close(h.entered)
		<-h.ctx.Done()
		return
	}
	h.ResponseWriter.WriteHeader(status)
}

func TestUDPManagedUplink(t *testing.T) {
	l, _, cfg, target := startLab(t, "v4", 1)
	var current atomic.Pointer[Native]
	var hold atomic.Pointer[chan struct{}]
	var reject atomic.Bool
	var posts atomic.Int32
	server, _, err := identity.Load(strings.TrimSuffix(l.client.ServerCertificate, ".pem"), []string{l.client.Identity + ".pem"}, true)
	if err != nil {
		t.Fatal(err)
	}
	h2 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == udpPath {
			posts.Add(1)
			if reject.Load() {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if ch := hold.Swap(nil); ch != nil {
				w = heldUDPReply{w, *ch, r.Context()}
			}
		}
		l.gateway.ServeHTTP(w, r)
	}))
	h2.TLS = server
	h2.EnableHTTP2 = true
	h2.StartTLS()
	t.Cleanup(h2.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	// Each candidate is a separate checked pool. Only this test's TCP
	// dialer maps the UDP addresses to the loopback H2 listener.
	publish := func(preferH2, reverse bool) *Native {
		t.Helper()
		c := l.client
		c.SOCKS = false
		if reverse {
			c.Remote, c.AlternateRemote = c.AlternateRemote, c.Remote
		}
		p, err := link.NewPool(ctx, cfg, new(net.Dialer), c.Remote, c.Remote, c.AlternateRemote)
		if err != nil {
			t.Fatal(err)
		}
		for _, addr := range []string{c.Remote, c.AlternateRemote} {
			p.H2Transport(addr).(*http.Transport).DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "tcp4", h2.Listener.Addr().String())
			}
		}
		q := newUDPPool(ctx, cfg, "")
		q.ordered, q.pinned, q.current = true, p, current.Load
		n := &Native{managed: true, config: c, pool: p, tls: cfg, udp: q}
		t.Cleanup(n.Close)
		if err := n.Check(ctx); err != nil {
			t.Fatal(err)
		}
		// Exercise both carriers deterministically regardless of which
		// authenticated grant won the local race.
		q.mu.Lock()
		q.preferred, q.preferH2 = c.Remote, preferH2
		q.mu.Unlock()
		if old := current.Swap(n); old != nil {
			old.Close()
		}
		return n
	}
	app, core := net.Pipe()
	defer app.Close()
	defer core.Close()
	begin := make(chan struct{})
	hold.Store(&begin)
	first := publish(true, false)
	done := make(chan struct{})
	go func() { defer close(done); first.UDP(ctx, core, testTarget) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("flow did not stop")
		}
	}()
	wait := func(ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-done:
			t.Fatal("flow ended early")
		case <-time.After(2 * time.Second):
			t.Fatal("missing H2 attachment")
		}
	}
	wait(begin)
	session := l.session()
	if session == nil {
		t.Fatal("missing initial session")
	}
	defer session.cancel()
	ready := func(epoch uint64) {
		t.Helper()
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		for {
			session.mu.Lock()
			ok := session.epoch == epoch && session.retried && session.active != nil && session.active.ready.Load()
			session.mu.Unlock()
			if ok && l.session() == session {
				return
			}
			select {
			case <-done:
				t.Fatal("flow ended before handover")
			case <-timer.C:
				t.Fatalf("expected epoch %d, got %d", epoch, l.epoch())
			case <-time.After(time.Millisecond):
			}
		}
	}
	var peer netip.AddrPort
	send := func(value byte) {
		t.Helper()
		deadline := time.Now().Add(time.Second)
		app.SetWriteDeadline(deadline)
		if _, err := app.Write([]byte{value}); err != nil {
			t.Fatal(err)
		}
		target.SetReadDeadline(deadline)
		var b [2]byte
		n, src, err := target.ReadFromUDPAddrPort(b[:])
		if err != nil || n != 1 || b[0] != value || peer.IsValid() && src != peer {
			t.Fatal("lost, duplicated or rebound target packet", value, err)
		}
		peer = src
	}
	reply := func(value byte) {
		t.Helper()
		deadline := time.Now().Add(time.Second)
		target.SetWriteDeadline(deadline)
		if _, err := target.WriteToUDPAddrPort([]byte{value}, peer); err != nil {
			t.Fatal(err)
		}
		app.SetReadDeadline(deadline)
		var b [2]byte
		if n, err := app.Read(b[:]); err != nil || n != 1 || b[0] != value {
			t.Fatal("lost or duplicated reply", value, err)
		}
	}

	publish(false, true)
	ready(0)
	send(1)
	reply(2)
	publish(true, true)
	ready(1)
	reply(3) // No extra application send or probe should be needed.
	send(4)
	mid := make(chan struct{})
	hold.Store(&mid)
	publish(true, false)
	wait(mid)
	if l.epoch() != 2 {
		t.Fatal("interrupted resume was not admitted")
	}
	publish(false, false)
	ready(3)
	reply(5)
	send(6)
	reject.Store(true)
	publish(true, true)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("rejected resume retried")
	}
	if posts.Load() != 4 || l.calls.Load() != 1 || l.session() != session || l.epoch() != 3 {
		t.Fatalf("posts %d, target dials %d, epoch %d", posts.Load(), l.calls.Load(), l.epoch())
	}
}

// A missing or incompatible publication cannot authorize a fresh
// association. These checks finish before either transport is touched.
func TestUDPManagedPublication(t *testing.T) {
	cfg := ClientConfig{UDP: true, Remote: "127.0.0.1:1", AlternateRemote: "[::1]:1", Identity: "device", ServerCertificate: "server"}
	old := &udpPool{ordered: true, pinned: new(link.Pool)}
	var active *Native
	old.current = func() *Native { return active }
	if _, err := old.openSession(t.Context(), cfg, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatal("missing publication", err)
	}
	for _, name := range []string{"unchecked", "unmanaged", "datagrams", "link pool", "credentials", "address", "device", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			n := &Native{managed: true, config: cfg, pool: new(link.Pool), tls: new(tls.Config)}
			n.config.Remote, n.config.AlternateRemote = cfg.AlternateRemote, cfg.Remote
			n.config.Interface = "replacement"
			n.udp = &udpPool{ordered: true, pinned: n.pool, cfg: n.tls, device: n.config.Interface, current: old.current}
			n.grant.Store(new(ports.Grant))
			active = n
			if _, err := old.published(cfg); err != nil {
				t.Fatal(err)
			}
			want := ErrDenied
			switch name {
			case "unchecked":
				n.grant.Store(nil)
			case "unmanaged":
				n.managed = false
			case "datagrams":
				n.udp.ordered = false
			case "link pool":
				n.udp.pinned = old.pinned
			case "credentials":
				n.config.ServerCertificate = "another"
			case "address":
				n.config.AlternateRemote = "127.0.0.1:2"
			case "device":
				n.config.Identity = "another"
			case "cancelled":
				cancel()
				want = context.Canceled
			}
			if _, err := old.openSession(ctx, cfg, nil, nil); !errors.Is(err, want) {
				t.Fatalf("got %v, want %v", err, want)
			}
		})
	}
}
