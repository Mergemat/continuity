package relay

import (
	"context"
	"errors"
	"net"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
)

func TestUDPSharedRecovery(t *testing.T) {
	target := localUDP(t)
	l := setupUDPLimit(t, target.LocalAddr().(*net.UDPAddr), "v6", 2)
	cfg, _, err := identity.Load(l.client.Identity, []string{l.client.ServerCertificate}, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	pool := newUDPPool(ctx, cfg, "")
	defer pool.close()
	open := func() (*udpLink, error) { return pool.open(ctx, cfg, l.client.Remote, "new", 0, "") }
	var links [2]*udpLink
	var wg sync.WaitGroup
	for i := range links {
		wg.Go(func() {
			link, e := open()
			if e != nil {
				t.Error(e)
				return
			}
			links[i] = link
		})
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	a, b := links[0], links[1]
	if a.conn != b.conn || a.stream == b.stream || a.handle == b.handle || a.handle == "" {
		t.Fatal("invalid isolation")
	}
	if extra, e := open(); !errors.Is(e, ErrDenied) {
		if extra != nil {
			extra.close(false)
		}
		t.Fatal("flow limit bypassed", e)
	}
	if _, e := pool.open(ctx, cfg.Clone(), l.client.Remote, "new", 0, ""); !errors.Is(e, ErrDenied) {
		t.Fatal("shared across identities")
	}
	var clients [2]udpClient
	var stop [2]context.CancelFunc
	var done [2]chan int
	for i, link := range links {
		child, end := context.WithCancel(ctx)
		stop[i] = end
		defer end()
		ready := make(chan struct{})
		done[i] = make(chan int, 1)
		clients[i].pool = pool
		go func() {
			resumes, _, _ := clients[i].maintain(child, l.client, link, func() { close(ready) })
			done[i] <- resumes
		}()
		select {
		case <-ready:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	// Both sessions have to resume on one new path after a transport loss.
	a.conn.CloseWithError(0, "")
	wait := func(i int, old *udpLink) *udpLink {
		t.Helper()
		for ctx.Err() == nil {
			cur := clients[i].current.Load()
			if cur != nil && cur != old {
				return cur
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("failed to resume", i)
		return nil
	}
	x, y := wait(0, a), wait(1, b)
	if x.conn == a.conn || x.conn != y.conn || x.handle != a.handle || y.handle != b.handle || x.remote != l.client.AlternateRemote {
		t.Fatal("lost session or shared path")
	}
	// Drop both directions without closing any socket. Keep offering new
	// packets while idle-path detection runs. Lost datagrams are never replayed.
	var src [2]net.Addr
	deliver := func(i int, link *udpLink) {
		t.Helper()
		if err := link.sender.send(append(udpHeader(nil, testTarget), byte(42+i))); err != nil {
			t.Fatal(err)
		}
		clients[i].sent.Add(1)
		target.SetReadDeadline(time.Now().Add(time.Second))
		var buf [8]byte
		n, from, err := target.ReadFromUDP(buf[:])
		if err != nil || n != 1 || buf[0] != byte(42+i) {
			t.Fatal("flow delivery failed", i, err)
		}
		if src[i] != nil && src[i].String() != from.String() {
			t.Fatal("changed upstream socket", i)
		}
		src[i] = from
	}
	deliver(0, x)
	deliver(1, y)
	if src[0].String() == src[1].String() {
		t.Fatal("shared upstream socket")
	}
	l.v4.mute.Store(true)
	start := time.Now()
	for time.Since(start) < 4*time.Second {
		waiting := false
		for i, old := range []*udpLink{x, y} {
			if clients[i].current.Load() == old {
				waiting = true
				if old.sender.send(append(udpHeader(nil, testTarget), 0)) == nil {
					clients[i].sent.Add(1)
				}
			}
		}
		if !waiting {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	x2, y2 := wait(0, x), wait(1, y)
	if x2.conn != y2.conn || x2.remote != l.client.Remote || x2.handle != a.handle || y2.handle != b.handle {
		t.Fatal("failed return to shared primary")
	}
	deliver(0, x2)
	deliver(1, y2)
	t.Logf("both flows delivered on original sockets after silent loss in %v", time.Since(start))
	finish := func(i int) {
		stop[i]()
		select {
		case n := <-done[i]:
			if n != 2 {
				t.Errorf("unexpected resumes %d", n)
			}
		case <-time.After(time.Second):
			t.Fatal("stuck stream", i)
		}
	}
	finish(0)
	if y2.conn.Context().Err() != nil {
		t.Fatal("sibling closed")
	}
	deliver(1, y2)
	finish(1)
	pool.close()
	if y.conn.Context().Err() == nil || y2.conn.Context().Err() == nil {
		t.Fatal("pool retained connection")
	}
	if _, err := open(); !errors.Is(err, context.Canceled) {
		t.Fatal("closed pool dialed again", err)
	}
}

func TestUDPSharedDialCancellation(t *testing.T) {
	target := localUDP(t)
	l := setupUDP(t, target.LocalAddr().(*net.UDPAddr), "v4")
	cfg, _, err := identity.Load(l.client.Identity, []string{l.client.ServerCertificate}, false)
	if err != nil {
		t.Fatal(err)
	}
	pool := newUDPPool(t.Context(), cfg, "")
	defer pool.close()
	// Hold the first flight until the waiter leaves. Dropping initial
	// packets would also exercise QUIC retransmission and its deadline.
	var expected *udpTransport
	func() {
		l.v4.writeMu.Lock()
		defer l.v4.writeMu.Unlock()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel()
		if _, err := pool.acquire(ctx, l.client.Remote); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		pool.mu.Lock()
		defer pool.mu.Unlock()
		expected = pool.paths[l.client.Remote]
		if expected == nil || expected.waiters != 0 {
			t.Fatal("canceled waiter did not release the shared dial")
		}
	}()
	path, err := pool.acquire(t.Context(), l.client.Remote)
	if err != nil || path != expected {
		t.Fatal("canceled waiter disrupted dial", err)
	}
}

// Exercise the real mTLS, SETTINGS and CONNECT exchanges with a known
// server-to-client delay. This reports stream setup only. It intentionally
// avoids timing assertions on busy or virtualized hosts.
func TestUDPSetupTime(t *testing.T) {
	if os.Getenv("CONTINUITY_MEASURE_UDP") != "1" {
		t.Skip("opt-in timing experiment")
	}
	target := localUDP(t)
	l := setupUDPLimit(t, target.LocalAddr().(*net.UDPAddr), "v4", 16)
	cfg, _, err := identity.Load(l.client.Identity, []string{l.client.ServerCertificate}, false)
	if err != nil {
		t.Fatal(err)
	}
	l.v4.delay.Store(int64(40 * time.Millisecond))
	pool := newUDPPool(t.Context(), cfg, "")
	defer pool.close()
	measure := func(p *udpPool) time.Duration {
		t.Helper()
		start := time.Now()
		link, err := p.open(t.Context(), cfg, l.client.Remote, "", 0, "")
		if err != nil {
			t.Fatal(err)
		}
		elapsed := time.Since(start)
		link.close(false)
		return elapsed
	}
	t.Logf("first pooled stream %v", measure(pool))
	var samples [2][]time.Duration
	for i := range 40 {
		for j := range 2 {
			k := (i + j) % 2
			p := pool
			if k == 0 {
				p = nil
			}
			samples[k] = append(samples[k], measure(p))
		}
	}
	for i, name := range []string{"dedicated", "reused"} {
		x := samples[i]
		slices.Sort(x)
		t.Logf("%s n=%d median=%v p95=%v", name, len(x), (x[19]+x[20])/2, x[37])
	}
}

func TestUnboundUDPSocketFamily(t *testing.T) {
	l, p, _, _ := startLab(t, "v4", 1)
	for _, remote := range []string{l.client.Remote, l.client.AlternateRemote} {
		path, err := p.acquire(t.Context(), remote)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := path.conn.LocalAddr().(*net.UDPAddr).IP.To4() != nil, path.conn.RemoteAddr().(*net.UDPAddr).IP.To4() != nil; got != want {
			t.Fatal("QUIC wildcard disagrees with gateway family")
		}
	}
}
