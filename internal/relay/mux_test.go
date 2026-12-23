package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func udpLoopback(t *testing.T, addr string) *net.UDPConn {
	t.Helper()
	s, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(addr)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func listenPair(t *testing.T) (*net.TCPListener, *net.UDPConn) {
	t.Helper()
	for attempt := 0; ; attempt++ {
		tcp := listenTest(t)
		udp, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(tcp.Addr().(*net.TCPAddr).AddrPort()))
		if err == nil {
			t.Cleanup(func() { udp.Close() })
			return tcp, udp
		}
		tcp.Close()
		if attempt >= 7 || !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal(err)
		}
	}
}

func routeCount(m *sync.Map) int {
	n := 0
	m.Range(func(_, _ any) bool { n++; return true })
	return n
}

func muxTLS(t *testing.T) *tls.ConnectionState {
	t.Helper()
	f := newFixture(t, 4, nil)
	f.check(t)
	path := f.client.flow.live
	req, err := f.client.flowRequest(t.Context(), path, http.MethodHead)
	if err != nil {
		t.Fatal(err)
	}
	res, err := path.h.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.TLS
}

func muxFixture(t *testing.T, blocked bool, dropPct int, delay time.Duration) (*fixture, *muxHub, *atomic.Int64, *atomic.Int64) {
	t.Helper()
	ln, proxy := listenPair(t)
	hub := &muxHub{socket: udpLoopback(t, "127.0.0.1:0")}
	// Match the gateway's buffers on both loopback hops. Otherwise a burst
	// can overflow the proxy before it applies the requested loss pattern.
	tuneUDPSocket(proxy)
	tuneUDPSocket(hub.socket)
	server := hub.socket.LocalAddr().(*net.UDPAddr).AddrPort()
	var upPkts, downPkts atomic.Int64

	go func() {
		// A fixed delay preserves packet order. A timer goroutine per packet
		// instead turns a burst into arbitrary reordering on busy runners.
		type delivery struct {
			at   time.Time
			dest netip.AddrPort
			data []byte
		}
		var pending chan delivery
		if delay > 0 {
			pending = make(chan delivery, 4096)
			defer close(pending)
			go func() {
				for d := range pending {
					time.Sleep(time.Until(d.at))
					_, _ = proxy.WriteToUDPAddrPort(d.data, d.dest)
				}
			}()
		}
		var client netip.AddrPort
		var b [muxMaxWire + 1]byte
		var seq uint64
		for {
			n, src, err := proxy.ReadFromUDPAddrPort(b[:])
			if err != nil {
				return
			}
			seq++
			dest := server
			if src == server {
				dest = client
				downPkts.Add(1)
			} else {
				client = src
				upPkts.Add(1)
			}
			if blocked || !dest.IsValid() {
				continue
			}
			if dropPct > 0 && int((seq*37)%100) < dropPct {
				continue
			}
			if pending != nil {
				pending <- delivery{time.Now().Add(delay), dest, bytes.Clone(b[:n])}
			} else {
				_, _ = proxy.WriteToUDPAddrPort(b[:n], dest)
			}
		}
	}()
	return fixtureWithHub(t, ln, 64, nil, nil, hub), hub, &upPkts, &downPkts
}

func TestMuxReplayWindow(t *testing.T) {
	state := muxTLS(t)
	token := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	tx, err := newMuxCipher(state, token, false)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := newMuxCipher(state, token, true)
	if err != nil {
		t.Fatal(err)
	}
	send := func(pktNum uint64) bool {
		var buf [muxMaxWire]byte
		sealed := tx.seal(buf[:], pktNum, []byte("hello"))
		gotNum, plain, ok := rx.open(sealed)
		return ok && gotNum == pktNum && string(plain) == "hello"
	}
	if !send(1) || send(1) {
		t.Fatal("duplicate pkt 1 accepted or first rejected")
	}
	if !send(500) {
		t.Fatal("jump to 500 failed")
	}
	if !send(2) || send(2) {
		t.Fatal("reordered pkt 2 failed")
	}
	if !send(1500) {
		t.Fatal("jump to 1500 failed")
	}
	if send(476) {
		t.Fatal("stale pkt beyond 1024 window accepted")
	}
	if !send(477) || send(477) {
		t.Fatal("edge of 1024 window failed")
	}
}

func TestMuxBidirectionalTCPAndUDP(t *testing.T) {
	f, hub, up, down := muxFixture(t, false, 0, 0)
	f.check(t)
	if f.client.flow.live.mux == nil {
		t.Fatal("mux session was not negotiated")
	}
	if !f.client.flow.live.mux.waitReady(t.Context(), 2*time.Second) {
		t.Fatal("mux session did not become ready")
	}
	if got := f.client.flow.live.mux.mtu.Load(); got != muxTargetPayload {
		t.Fatalf("expected MTU %d, got %d", muxTargetPayload, got)
	}

	tcpConn := startFlow(t.Context(), f.client, false)
	defer tcpConn.Close()
	for _, size := range []int{1, 64, 1300, 1500, 32 << 10, 8 << 20} {
		if err := roundTrip(tcpConn, size); err != nil {
			t.Fatalf("tcp size=%d: %v", size, err)
		}
	}

	udpConn := startFlow(t.Context(), f.client, true)
	defer udpConn.Close()
	for _, size := range []int{1, 64, 1200, 1400, 1800, 2048} {
		if err := roundTrip(udpConn, size); err != nil {
			t.Fatalf("udp size=%d: %v", size, err)
		}
	}

	if up.Load() < 50 || down.Load() < 50 {
		t.Fatalf("expected UDP mux traffic, got up=%d down=%d", up.Load(), down.Load())
	}

	tcpConn.Close()
	udpConn.Close()
	f.client.Close()
	deadline := time.Now().Add(2 * time.Second)
	for routeCount(&hub.routes) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("mux routes leaked: %d", routeCount(&hub.routes))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestMuxHalfClose(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		a, client := tcpPair(t)
		server, b := tcpPair(t)
		ln, udp := listenPair(t)
		hub := &muxHub{socket: udp}
		f := fixtureWithHub(t, ln, 8, func(context.Context, netip.AddrPort, bool) (io.ReadWriteCloser, error) {
			return server, nil
		}, nil, hub)
		f.check(t)
		if !f.client.flow.live.mux.waitReady(t.Context(), 2*time.Second) {
			t.Fatal("mux not ready")
		}
		go f.client.TCP(t.Context(), client, testTarget)
		if reverse {
			a, b = b, a
		}
		for _, msg := range []string{"hello-from-first", "reply-after-half-close"} {
			if _, err := io.WriteString(a, msg); err != nil {
				t.Fatal(err)
			}
			if err := a.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(b)
			if err != nil || string(got) != msg {
				t.Fatalf("reverse=%v got %q err=%v", reverse, got, err)
			}
			a, b = b, a
		}
	}
}

func TestMuxConcurrentLossyLink(t *testing.T) {
	f, _, up, down := muxFixture(t, false, 5, 15*time.Millisecond)
	f.check(t)
	if !f.client.flow.live.mux.waitReady(t.Context(), 2*time.Second) {
		t.Fatal("mux not ready on 5% lossy link")
	}

	const streams = 12
	var wg sync.WaitGroup
	errs := make(chan error, streams)
	for i := range streams {
		wg.Go(func() {
			c := startFlow(t.Context(), f.client, false)
			defer c.Close()
			c.SetDeadline(time.Now().Add(15 * time.Second))
			size := 256 << 10
			if i%3 == 0 {
				size = 1 << 20
			}
			errs <- roundTrip(c, size)
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent lossy stream failed: %v (packets up=%d down=%d)", err, up.Load(), down.Load())
		}
	}
}

func TestMuxFallbackWhenUDPBlocked(t *testing.T) {
	f, _, _, down := muxFixture(t, true, 0, 0)
	f.check(t)
	c := startFlow(t.Context(), f.client, false)
	defer c.Close()
	if err := roundTrip(c, 512<<10); err != nil {
		t.Fatalf("TLS fallback failed when UDP blocked: %v", err)
	}
	if down.Load() != 0 {
		t.Fatalf("expected 0 UDP packets when blocked, got %d", down.Load())
	}
}

func TestMuxLossyThroughputSpeed(t *testing.T) {
	state := muxTLS(t)
	// Only the TLS fixture needs real sockets. Run the simulated link and
	// the pacers on the same clock, independent of host scheduling delays.
	synctest.Test(t, func(t *testing.T) {
		testMuxLossyThroughput(t, state)
	})
}

func testMuxLossyThroughput(t *testing.T, state *tls.ConnectionState) {
	token := [16]byte{99, 88, 77, 66}
	clientCipher, err := newMuxCipher(state, token, false)
	if err != nil {
		t.Fatal(err)
	}
	serverCipher, err := newMuxCipher(state, token, true)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	const transferBytes = 8 << 20
	payload := make([]byte, transferBytes)
	rand.Read(payload)

	var srvSess, cliSess *muxSession
	srvSess = newMuxSession(ctx, serverCipher, true, func(_ context.Context, st *muxStream, dst netip.AddrPort, _ bool) bool {
		go func() {
			defer st.Close()
			if dst.Port() == 443 {
				_, _ = st.Write(payload)
				_ = st.CloseWrite()
				return
			}
			n, _ := io.Copy(io.Discard, st)
			var hdr [8]byte
			binary.BigEndian.PutUint64(hdr[:], uint64(n))
			_, _ = st.Write(hdr[:])
			_ = st.CloseWrite()
		}()
		return true
	})
	cliSess = newMuxSession(ctx, clientCipher, false, nil)

	simPipe := func(dst *muxSession, rateMbps float64, oneWay time.Duration, lossEvery int) func([]byte) error {
		var mu sync.Mutex
		var nextSend time.Time
		var seq int
		inCh := make(chan []byte, 4096)
		go func() {
			var scratch [muxMaxAckRanges]ackRange
			for {
				select {
				case <-ctx.Done():
					return
				case pkt := <-inCh:
					dst.handlePacket(pkt, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 50000), scratch[:])
				}
			}
		}()
		return func(wire []byte) error {
			mu.Lock()
			seq++
			if lossEvery > 0 && seq%lossEvery == 0 {
				mu.Unlock()
				return nil
			}
			now := time.Now()
			if nextSend.Before(now) {
				nextSend = now
			}
			txTime := time.Duration(float64(len(wire)*8) / (rateMbps * 1e6) * float64(time.Second))
			nextSend = nextSend.Add(txTime)
			qDelay := nextSend.Sub(now)
			if qDelay > 80*time.Millisecond {
				nextSend = nextSend.Add(-txTime)
				mu.Unlock()
				return nil
			}
			mu.Unlock()
			cp := bytes.Clone(wire)
			time.AfterFunc(qDelay+oneWay, func() {
				select {
				case inCh <- cp:
				default:
				}
			})
			return nil
		}
	}

	cliSess.sendRaw = simPipe(srvSess, 200, 20*time.Millisecond, 33)
	srvSess.sendRaw = simPipe(cliSess, 200, 20*time.Millisecond, 33)

	// Bound a stalled transfer in simulated time, even with keepalives.
	timeout := time.AfterFunc(5*time.Second, cliSess.Close)
	defer timeout.Stop()
	go srvSess.runTX()
	go cliSess.runTX()
	go cliSess.runClientHandshake()
	t.Cleanup(func() {
		cliSess.Close()
		srvSess.Close()
	})

	if !cliSess.waitReady(ctx, 2*time.Second) {
		t.Fatal("simulated mux handshake did not complete")
	}

	start := time.Now()
	stDown, err := cliSess.OpenStream(netip.MustParseAddrPort("1.1.1.1:443"), false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(stDown)
	downDur := time.Since(start)
	stDown.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("download mismatch: got %d bytes, err=%v", len(got), err)
	}
	downMbps := float64(len(got)*8) / downDur.Seconds() / 1e6
	t.Logf("3%% loss 40ms RTT 200Mbps pipe -> DOWNLOAD: %.1f Mbps (%v)", downMbps, downDur.Round(time.Millisecond))
	if downMbps < 60 {
		t.Fatalf("download too slow under 3%% loss: %.1f Mbps", downMbps)
	}

	start = time.Now()
	stUp, err := cliSess.OpenStream(netip.MustParseAddrPort("1.1.1.1:8443"), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stUp.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := stUp.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var ackBuf [8]byte
	if _, err := io.ReadFull(stUp, ackBuf[:]); err != nil {
		t.Fatal(err)
	}
	upDur := time.Since(start)
	stUp.Close()
	if binary.BigEndian.Uint64(ackBuf[:]) != transferBytes {
		t.Fatalf("upload byte count mismatch: got %d", binary.BigEndian.Uint64(ackBuf[:]))
	}
	upMbps := float64(transferBytes*8) / upDur.Seconds() / 1e6
	t.Logf("3%% loss 40ms RTT 200Mbps pipe -> UPLOAD:   %.1f Mbps (%v)", upMbps, upDur.Round(time.Millisecond))
	if upMbps < 60 {
		t.Fatalf("upload too slow under 3%% loss: %.1f Mbps", upMbps)
	}
}
