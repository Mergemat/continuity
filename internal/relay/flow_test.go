package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/capacity"
	"github.com/Mergemat/continuity/internal/flowbridge"
	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/ports"
)

var testTarget = netip.MustParseAddrPort("1.1.1.1:443")

func listenTest(t *testing.T) *net.TCPListener {
	t.Helper()
	pc, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc
}

type fixture struct {
	client            *Native
	handshakes, dials atomic.Int64
}

func newFixture(t *testing.T, limit int, dial dialFunc) *fixture {
	t.Helper()
	return fixtureOn(t, listenTest(t), limit, dial)
}

func fixtureOn(t testing.TB, pc net.Listener, limit int, dial dialFunc) *fixture {
	t.Helper()
	return fixtureWithHello(t, pc, limit, dial, nil)
}

func fixtureWithHello(t testing.TB, pc net.Listener, limit int, dial dialFunc, hello func(*tls.ClientHelloInfo) (*tls.Config, error)) *fixture {
	t.Helper()
	return fixtureWithHub(t, pc, limit, dial, hello, nil)
}
func fixtureWithHub(t testing.TB, pc net.Listener, limit int, dial dialFunc, hello func(*tls.ClientHelloInfo) (*tls.Config, error), hub *muxHub) *fixture {
	t.Helper()
	f := new(fixture)
	dir := t.TempDir()
	client, server := filepath.Join(dir, "device"), filepath.Join(dir, "gateway")
	for _, id := range []string{client, server} {
		if err := identity.Generate(id, "127.0.0.1,::1"); err != nil {
			t.Fatal(err)
		}
	}
	cfg, pins, err := identity.Load(server, []string{client + ".pem"}, true)
	if err != nil {
		t.Fatal(err)
	}
	cfg.GetConfigForClient = hello
	verify := cfg.VerifyConnection
	cfg.VerifyConnection = func(st tls.ConnectionState) error {
		f.handshakes.Add(1)
		return verify(st)
	}
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(t.Context())
	if dial == nil {
		dial = echoDial
	}
	policySet := map[identity.Pin]policy{pins[0]: {UDP: true, limit: limit}}
	go func() {
		done <- serveGateway(ctx, cfg, pc, policySet, func(ctx context.Context, dst netip.AddrPort, udp bool) (io.ReadWriteCloser, error) {
			f.dials.Add(1)
			return dial(ctx, dst, udp)
		}, hub)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	tc, gwPins, err := identity.Load(client, []string{server + ".pem"}, false)
	if err != nil {
		t.Fatal(err)
	}
	f.client, err = newFlowNative(ctx, NativeConfig{Remote: pc.Addr().String(), UDP: true}, tc, gwPins[0], 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.client.Close)
	return f
}

type pipe struct{ net.Conn }

func (p pipe) CloseWrite() error { return p.Close() }

func echoDial(_ context.Context, _ netip.AddrPort, _ bool) (io.ReadWriteCloser, error) {
	a, b := net.Pipe()
	go func() { defer b.Close(); io.Copy(b, b) }()
	return pipe{a}, nil
}

func (f *fixture) check(t testing.TB) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	if err := f.client.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if f.handshakes.Load() != 1 || f.dials.Load() != 0 {
		t.Fatal("grant opened a destination or a second connection")
	}
}

func startFlow(ctx context.Context, n flowbridge.Handler, udp bool) net.Conn {
	a, b := net.Pipe()
	a.SetDeadline(time.Now().Add(8 * time.Second))
	if udp {
		go n.UDP(ctx, b, testTarget)
	} else {
		go n.TCP(ctx, pipe{b}, testTarget)
	}
	return a
}

func roundTrip(c net.Conn, size int) error {
	input := make([]byte, size)
	rand.Read(input)
	sent := make(chan error, 1)
	go func() { _, err := c.Write(input); sent <- err }()
	output := make([]byte, size)
	if _, err := io.ReadFull(c, output); err != nil {
		return err
	}
	if !bytes.Equal(input, output) {
		return errors.New("echo mismatch")
	}
	return <-sent
}

func TestFlow(t *testing.T) {
	f := newFixture(t, 256, nil)
	f.check(t)
	for _, udp := range []bool{false, true} {
		a := startFlow(t.Context(), f.client, udp)
		defer a.Close()
		for _, size := range []int{1, 200, 256, 1050, 1190, 1500, 2048} {
			if err := roundTrip(a, size); err != nil {
				t.Fatalf("udp=%t size=%d: %v", udp, size, err)
			}
		}
		if !udp {
			if err := roundTrip(a, 5<<20); err != nil {
				t.Fatal(err)
			}
		}
	}
	if f.handshakes.Load() != 1 || f.dials.Load() != 2 {
		t.Fatalf("handshakes %d opens %d", f.handshakes.Load(), f.dials.Load())
	}
}

func TestBlockedDestination(t *testing.T) {
	// Leave headroom on constrained hosts. Exercise the full production
	// ceiling wherever the available budget permits it.
	limit := capacity.Current()
	if limit < capacity.Max {
		limit /= 2
	}
	if limit < 2 {
		t.Skip("cannot admit two destinations")
	}
	siblings := limit - 1
	started := make(chan struct{})
	stalled, peer := net.Pipe()
	defer stalled.Close()
	var first atomic.Bool
	var arrived atomic.Int32
	release := make(chan struct{})
	f := newFixture(t, limit, func(ctx context.Context, dst netip.AddrPort, udp bool) (io.ReadWriteCloser, error) {
		if first.CompareAndSwap(false, true) {
			close(started)
			return pipe{peer}, nil
		}
		// All destinations must be admitted before any can finish.
		if arrived.Add(1) == int32(siblings) {
			close(release)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-release:
		}
		return echoDial(ctx, dst, udp)
	})
	f.check(t)
	slow := startFlow(t.Context(), f.client, false)
	slow.SetDeadline(time.Time{})
	defer slow.Close()
	finished := make(chan error, 1)
	go func() { _, err := slow.Write(make([]byte, 16<<20)); finished <- err }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("missing stalled destination")
	}
	var wg sync.WaitGroup
	var ok atomic.Int32
	var firstFailure sync.Once
	for i := range siblings {
		wg.Go(func() {
			udp := i%4 == 0
			a := startFlow(t.Context(), f.client, udp)
			defer a.Close()
			// The first sibling waits for every other OPEN before its echo
			// can start. Budget for the whole wave under the race detector.
			a.SetDeadline(time.Now().Add(30 * time.Second))
			size := 16 << 10
			if udp {
				size = 1400
			}
			if err := roundTrip(a, size); err == nil {
				ok.Add(1)
			} else {
				firstFailure.Do(func() { t.Errorf("sibling %d (udp=%t): %v", i, udp, err) })
			}
		})
	}
	wg.Wait()
	select {
	case err := <-finished:
		t.Fatalf("stalled upload ended: %v", err)
	default:
	}
	t.Logf("%d/%d siblings completed, %d handshakes, %d destinations", ok.Load(), siblings, f.handshakes.Load(), f.dials.Load())
	if int(ok.Load()) != siblings || f.handshakes.Load() != 1 || int(f.dials.Load()) != limit {
		t.Fatal("cross-stream interference")
	}
	slow.Close()
	stalled.Close()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("stalled sender leaked")
	}
}

func TestGrant(t *testing.T) {
	f := newFixture(t, 1, nil)
	f.check(t)
	for _, addr := range []string{"127.0.0.1:443", "[::ffff:1.1.1.1]:443", "1.1.1.1:53", "1.1.1.1:22", "10.1.1.1:80"} {
		dst := netip.MustParseAddrPort(addr)
		if f.client.Allow(dst, false) || f.client.Allow(dst, true) {
			t.Fatal("unexpected grant", addr)
		}
	}
	if err := f.client.installGrant(ports.Grant{}); err != nil {
		t.Fatal(err)
	}
	a := startFlow(t.Context(), f.client, false)
	defer a.Close()
	if err := roundTrip(a, 256); err != nil {
		t.Fatal(err)
	}
	b := startFlow(t.Context(), f.client, true)
	defer b.Close()
	if err := roundTrip(b, 64); err == nil {
		t.Fatal("device limit bypass")
	}
	if err := roundTrip(a, 128); err != nil || f.dials.Load() != 1 {
		t.Fatal("reject disrupted live stream", err)
	}
}

func TestNoDowngrade(t *testing.T) {
	f := newFixture(t, 8, nil)
	f.client.tls.CurvePreferences = []tls.CurveID{tls.X25519}
	if err := f.client.Check(t.Context()); err == nil || f.client.grant.Load() != nil || f.dials.Load() != 0 {
		t.Fatal("accepted non-hybrid connection")
	}
}

func TestReconnectWithoutReplay(t *testing.T) {
	f := newFixture(t, 32, nil)
	f.check(t)
	a := startFlow(t.Context(), f.client, false)
	defer a.Close()
	if err := roundTrip(a, 64); err != nil {
		t.Fatal(err)
	}
	f.client.flow.live.h.Close()
	if _, err := a.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("lost connection did not end the old flow", err)
	}
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			b := startFlow(t.Context(), f.client, false)
			defer b.Close()
			if err := roundTrip(b, 64); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if f.handshakes.Load() != 2 || f.dials.Load() != 13 {
		t.Fatal("duplicated handshake or destination", f.handshakes.Load(), f.dials.Load())
	}
}

func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	b, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	for _, c := range []*net.TCPConn{a, b} {
		c.SetDeadline(time.Now().Add(4 * time.Second))
	}
	return a, b
}

func TestTCPHalfClose(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		a, client := tcpPair(t)
		server, b := tcpPair(t)
		f := newFixture(t, 4, func(context.Context, netip.AddrPort, bool) (io.ReadWriteCloser, error) { return server, nil })
		f.check(t)
		go f.client.TCP(t.Context(), client, testTarget)
		if reverse {
			a, b = b, a
		}
		for _, payload := range []string{"request", "response after FIN"} {
			if _, err := io.WriteString(a, payload); err != nil {
				t.Fatal(err)
			}
			if err := a.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(b)
			if err != nil || string(got) != payload {
				t.Fatalf("reverse=%t want=%q got=%q err=%v", reverse, payload, got, err)
			}
			a, b = b, a
		}
	}
}

func TestCheckRevalidatesGrant(t *testing.T) {
	f := newFixture(t, 4, nil)
	f.check(t)
	// Ask for a capability the gateway doesn't grant. A cached connection
	// alone must never satisfy the supervisor's health check.
	f.client.config.Extended = true
	if err := f.client.Check(t.Context()); !errors.Is(err, ErrDenied) {
		t.Fatalf("check returned %v", err)
	}
	f.client.config.Extended = false
	f.check(t)
}

func TestAddressFailure(t *testing.T) {
	for _, err := range []error{ErrDenied, context.Canceled, &tls.CertificateVerificationError{Err: ErrDenied}} {
		if pathUnavailable(err) {
			t.Fatal("treated a non-route error as a missing path", err)
		}
	}
	if !pathUnavailable(&net.OpError{Op: "dial", Err: syscall.ENETUNREACH}) {
		t.Fatal("missed unreachable network")
	}
}

func TestUnavailableIPv6(t *testing.T) {
	f := newFixture(t, 8, nil)
	v4 := f.client.flow.addresses[0]
	// The IPv6 listener never completes TLS, simulating a silent path.
	sink, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback, Port: int(v4.Port())})
	if err != nil {
		t.Skip("IPv6 loopback unavailable", err)
	}
	defer sink.Close()
	f.client.flow.addresses, err = gatewayAddresses(sink.Addr().String(), v4.String())
	if err != nil {
		t.Fatal(err)
	}
	f.check(t)
	if f.client.flow.addresses[0] != v4 {
		t.Fatal("lost working address")
	}
	f.client.flow.live.h.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := f.client.Check(ctx); err != nil {
		t.Fatal("reconnect waited for the broken path", err)
	}
	if f.handshakes.Load() != 2 || f.dials.Load() != 0 {
		t.Fatal("unexpected extra gateway session or destination")
	}
}

// Simulate a route that silently drops all replies after a successful grant.
// The gateway can still receive the OPEN, so retrying it would be unsafe.
type silentListener struct {
	net.Listener
	drop  atomic.Bool
	pause atomic.Pointer[chan struct{}]
}

func (l *silentListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return silentConn{c, l}, nil
}

type silentConn struct {
	net.Conn
	listener *silentListener
}

func (c silentConn) Write(b []byte) (int, error) {
	if resume := c.listener.pause.Load(); resume != nil {
		<-*resume
	}
	if c.listener.drop.Load() {
		return len(b), nil
	}
	return c.Conn.Write(b)
}

func TestSilentPathRecovery(t *testing.T) {
	l := &silentListener{Listener: listenTest(t)}
	f := fixtureOn(t, l, 16, nil)
	f.check(t)
	l.drop.Store(true)
	old := f.client.flow.live
	a := startFlow(t.Context(), f.client, false)
	defer a.Close()
	a.SetDeadline(time.Now().Add(11 * time.Second))
	start := time.Now()
	if err := roundTrip(a, 128); err == nil || old.h.Err() == nil {
		t.Fatalf("dead path still in use after %v: %v", time.Since(start), err)
	}
	elapsed := time.Since(start)
	t.Log("silent path retired after", elapsed)
	if elapsed < 4*time.Second || elapsed >= 6*time.Second {
		t.Fatalf("unexpected loopback outage detection time %v", elapsed)
	}
	l.drop.Store(false)
	b := startFlow(t.Context(), f.client, false)
	defer b.Close()
	if err := roundTrip(b, 100); err != nil {
		t.Fatal(err)
	}
	if f.handshakes.Load() != 2 || f.dials.Load() != 2 {
		t.Fatalf("unexpected handshakes %d or dials %d", f.handshakes.Load(), f.dials.Load())
	}
}

// A healthy gateway still answers HEAD while it is waiting on the origin.
func TestSlowOriginKeepsPath(t *testing.T) {
	f := newFixture(t, 4, func(ctx context.Context, dst netip.AddrPort, udp bool) (io.ReadWriteCloser, error) {
		if !udp {
			select {
			case <-time.After(3500 * time.Millisecond):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return echoDial(ctx, dst, udp)
	})
	f.check(t)
	fast := startFlow(t.Context(), f.client, true)
	defer fast.Close()
	if err := roundTrip(fast, 100); err != nil {
		t.Fatal(err)
	}
	slow := startFlow(t.Context(), f.client, false)
	defer slow.Close()
	if err := roundTrip(slow, 64); err != nil {
		t.Fatal(err)
	}
	if err := roundTrip(fast, 100); err != nil {
		t.Fatal(err)
	}
	if f.handshakes.Load() != 1 || f.dials.Load() != 2 {
		t.Fatal("slow origin displaced another flow")
	}
}

// A browser may abandon the request which triggered the gateway check
// while a second tab is still waiting on the same unresponsive connection.
func TestSilentPathAfterFirstCallerLeaves(t *testing.T) {
	t.Parallel()
	l := &silentListener{Listener: listenTest(t)}
	f := fixtureOn(t, l, 16, nil)
	f.check(t)
	old := f.client.flow.live
	l.drop.Store(true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first := startFlow(ctx, f.client, false)
	defer first.Close()
	first.SetDeadline(time.Now().Add(14 * time.Second))
	firstDone := make(chan error, 1)
	go func() { firstDone <- roundTrip(first, 64) }()
	start := time.Now()
	waitForPending := func(count int, limit time.Duration) {
		t.Helper()
		for {
			old.mu.Lock()
			n := 0
			if old.probe != nil {
				n = len(old.probe.pending)
			}
			old.mu.Unlock()
			if n == count {
				return
			}
			if time.Since(start) > limit {
				t.Fatalf("waiting for %d pending requests, got %d", count, n)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitForPending(1, 5*time.Second)
	second := startFlow(t.Context(), f.client, true)
	defer second.Close()
	second.SetDeadline(start.Add(11 * time.Second))
	secondDone := make(chan error, 1)
	go func() { secondDone <- roundTrip(second, 100) }()
	waitForPending(2, 7500*time.Millisecond)
	cancel()
	if err := <-firstDone; err == nil {
		t.Fatal("first succeeded on a silent path")
	}
	if err := <-secondDone; err == nil || old.h.Err() == nil {
		t.Fatalf("abandoned request disabled recovery after %v: %v", time.Since(start), err)
	}
	t.Log("silent path retired after cancellation in", time.Since(start))
	l.drop.Store(false)
	fresh := startFlow(t.Context(), f.client, false)
	defer fresh.Close()
	if err := roundTrip(fresh, 64); err != nil {
		t.Fatal(err)
	}
	if f.handshakes.Load() != 2 || f.dials.Load() != 3 {
		t.Fatal("connection churn or replay")
	}
}

func TestProbeExpiry(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	old := &flowProbe{pending: map[*http.Request]struct{}{req: {}}}
	current := &flowProbe{pending: map[*http.Request]struct{}{req: {}}}
	path := &flowPathConn{probe: current}
	if path.finishProbe(old, true) || path.probe != current {
		t.Fatal("stale timeout displaced the active check")
	}
	if path.finishProbe(current, false) || path.probe != nil {
		t.Fatal("answered check left a stale probe or retired a healthy socket")
	}
	path.probe = current
	cancel()
	if path.finishProbe(current, true) || path.probe != nil {
		t.Fatal("retired the socket for an abandoned request")
	}
}

func TestProbeWindow(t *testing.T) {
	const ms = time.Millisecond
	for _, tc := range []struct {
		rtt, delay, budget time.Duration
	}{
		{0, 3 * time.Second, 5 * time.Second},
		{ms, time.Second, 3 * time.Second},
		{300 * ms, 1200 * ms, 3 * time.Second},
		{500 * ms, 2 * time.Second, 4 * time.Second},
		{700 * ms, 2800 * ms, 5 * time.Second},
		{2 * time.Second, 3 * time.Second, 5 * time.Second},
	} {
		path := new(flowPathConn)
		path.grantRTT.Store(int64(tc.rtt))
		if a, b := path.probeWindow(); a != tc.delay || b != tc.budget {
			t.Fatalf("grant %s: got delay %s, budget %s", tc.rtt, a, b)
		}
		path.serving.Add(1)
		if a, b := path.probeWindow(); a != 3*time.Second || b != 12*time.Second {
			t.Fatal("shortened the window with active traffic")
		}
	}
}

func TestNewStreamSurvivesAcceleratedProbeExpiry(t *testing.T) {
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &flowProbe{accelerated: true, pending: map[*http.Request]struct{}{req: {}}}
	path := &flowPathConn{probe: p}
	path.serving.Add(1)
	if path.finishProbe(p, true) || path.probe != nil {
		t.Fatal("fast probe displaced a newly established stream")
	}
}

// A temporary pause longer than the fast timeout must not tear down an
// established stream. Delay whole server writes without losing TLS bytes.
func TestBusyPathSurvivesBriefOutage(t *testing.T) {
	t.Parallel()
	listener := &silentListener{Listener: listenTest(t)}
	f := fixtureOn(t, listener, 8, nil)
	f.check(t)
	old := startFlow(t.Context(), f.client, true)
	defer old.Close()
	if err := roundTrip(old, 64); err != nil {
		t.Fatal(err)
	}
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	listener.pause.Store(&resume)
	second := startFlow(t.Context(), f.client, false)
	defer second.Close()
	second.SetDeadline(time.Now().Add(16 * time.Second))
	old.SetDeadline(time.Now().Add(16 * time.Second))
	start := time.Now()
	timer := time.AfterFunc(10*time.Second, release)
	defer timer.Stop()
	if err := roundTrip(second, 128); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < 10*time.Second {
		t.Fatal("response escaped pause")
	}
	if err := roundTrip(old, 128); err != nil {
		t.Fatal(err)
	}
	if f.handshakes.Load() != 1 || f.dials.Load() != 2 {
		t.Fatal("reconnected or retried a submitted request")
	}
}
