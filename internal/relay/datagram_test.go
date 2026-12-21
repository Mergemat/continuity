package relay

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/flowwire"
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

// An ephemeral TCP port can already belong to a different UDP
// socket. Keep both listeners reserved together for the entire test.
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

// Give the test control over UDP loss separately from the TLS listener.
type udpPath struct {
	probes   atomic.Int64
	sources  sync.Map
	blocked  atomic.Bool
	dropNext atomic.Int64
	dropDown atomic.Bool
	dropAck  atomic.Bool
	up, down atomic.Int64
}

func datagramFixture(t *testing.T, blocked bool, downloads bool) (*fixture, *silentListener, *udpPath, *datagramHub) {
	t.Helper()
	ln, proxy := listenPair(t)
	tcp := &silentListener{Listener: ln}
	hub := &datagramHub{packets: true, socket: udpLoopback(t, "127.0.0.1:0"), downloads: downloads}

	server := hub.socket.LocalAddr().(*net.UDPAddr).AddrPort()
	path := new(udpPath)
	path.blocked.Store(blocked)
	go func() {
		var client netip.AddrPort
		var b [datagramSize + 1]byte
		for {
			n, src, e := proxy.ReadFromUDPAddrPort(b[:])
			if e != nil {
				return
			}
			dest := server
			if src == server {
				dest = client
				path.down.Add(1)
				if path.dropDown.Swap(false) || path.dropNext.Load() > 0 && path.dropNext.Add(-1) >= 0 {
					continue
				}
			} else {
				client = src
				path.sources.Store(src, struct{}{})
				if n >= 16 && b[8]>>6 == 3 {
					path.probes.Add(1)
				}
				path.up.Add(1)
				if path.dropAck.Load() {
					continue
				}
			}
			if !path.blocked.Load() {
				proxy.WriteToUDPAddrPort(b[:n], dest)
			}
		}
	}()
	return fixtureWithHub(t, tcp, 16, nil, nil, hub), tcp, path, hub
}

func TestDatagramDuringTCPStall(t *testing.T) {
	t.Parallel()
	f, tcp, path, hub := datagramFixture(t, false, false)
	f.check(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := startFlow(ctx, f.client, true)
	defer c.Close()
	for i := 0; i < 100 && path.down.Load() < 2; i++ {
		if err := roundTrip(c, 80); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if path.down.Load() < 2 {
		t.Fatalf("no datagram traffic, sent %d received %d", path.up.Load(), path.down.Load())
	}
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	tcp.pause.Store(&resume)
	before := path.down.Load()
	c.SetDeadline(time.Now().Add(time.Second))
	for i := 1; i <= 32; i++ {
		if err := roundTrip(c, datagramPayload); err != nil {
			t.Fatalf("packet %d stalled behind TCP: %v", i, err)
		}
	}
	if got := path.down.Load() - before; got != 32 {
		t.Fatalf("got %d UDP replies", got)
	}
	before = path.up.Load()
	if err := roundTrip(c, datagramPayload+1); err != nil {
		t.Fatal(err)
	}
	if path.up.Load() != before+2 {
		t.Fatal("expected two UDP fragments")
	}
	if err := roundTrip(c, flowwire.MaxPacket); err != nil {
		t.Fatal(err)
	}
	release()
	tcp.pause.Store(nil)
	if f.handshakes.Load() != 1 || f.dials.Load() != 1 {
		t.Fatal("unexpected redial")
	}
	cancel()
	deadline := time.Now().Add(time.Second)
	for {
		found := false
		hub.routes.Range(func(k, v any) bool { found = true; return false })
		if !found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("route survived cancellation")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestDatagramBlocked(t *testing.T) {
	t.Parallel()
	f, _, path, _ := datagramFixture(t, true, false)
	f.check(t)
	c := startFlow(t.Context(), f.client, true)
	defer c.Close()
	for range 8 {
		if err := roundTrip(c, 1200); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if path.up.Load() == 0 || path.down.Load() != 0 || f.dials.Load() != 1 {
		t.Fatalf("probe count %d replies %d opens %d", path.up.Load(), path.down.Load(), f.dials.Load())
	}
}

func TestDatagramLossAndRevalidation(t *testing.T) {
	t.Parallel()
	f, _, path, _ := datagramFixture(t, false, false)
	f.check(t)
	c := startFlow(t.Context(), f.client, true)
	defer c.Close()
	c.SetDeadline(time.Now().Add(12 * time.Second))
	for i := 0; i < 100 && path.down.Load() < 2; i++ {
		if err := roundTrip(c, 80); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if path.down.Load() < 2 {
		t.Fatal("UDP did not start")
	}
	path.blocked.Store(true)
	before := path.up.Load()
	if _, err := c.Write([]byte("lost")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for path.up.Load() == before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if path.up.Load() != before+1 {
		t.Fatal("expected one dropped datagram")
	}
	time.Sleep(datagramLease + 50*time.Millisecond)
	if path.up.Load() != before+1 {
		t.Fatal("traffic sent while idle")
	}
	path.blocked.Store(false)
	if err := roundTrip(c, 234); err != nil {
		t.Fatal("stream fallback or unexpected replay", err)
	}
	for i := 0; i < 100 && path.up.Load() < before+3; i++ {
		if err := roundTrip(c, 123); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if path.up.Load() < before+3 || f.dials.Load() != 1 {
		t.Fatal("did not resume the same association")
	}
}

func TestDatagramDelivery(t *testing.T) {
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
	defer res.Body.Close()
	pair := func(server bool, token [16]byte) *datagramLink {
		t.Helper()
		l, err := newDatagram(res.TLS, token, server)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	token := [16]byte{4}
	tx, rx := pair(false, token), pair(true, token)
	var packets [][]byte
	tx.send = func(wire []byte) error {
		if len(wire) > datagramSize {
			t.Fatal("exceeded packet bound")
		}
		packets = append(packets, bytes.Clone(wire))
		return nil
	}
	send := func(data []byte) {
		t.Helper()
		if err := tx.write(data); err != nil {
			t.Fatal(err)
		}
	}
	large := bytes.Repeat([]byte("test"), 512)
	send(large)
	send([]byte("next"))
	send(large)
	send(nil)
	if len(packets) != 6 || len(packets[5]) != datagramSize {
		t.Fatal("unexpected packet count or probe size")
	}
	if bytes.Contains(packets[0], large[:128]) {
		t.Fatal("plaintext on UDP path")
	}
	token[15]++
	if _, ok := pair(true, token).open(bytes.Clone(packets[2])); ok {
		t.Fatal("cross-association delivery")
	}
	if _, ok := tx.open(bytes.Clone(packets[2])); ok {
		t.Fatal("wrong direction")
	}
	bad := bytes.Clone(packets[2])
	bad[len(bad)-1] ^= 1
	if _, ok := rx.open(bad); ok {
		t.Fatal("accepted altered packet")
	}
	check := func(i int, deliver bool, want []byte) {
		t.Helper()
		p, ok := rx.open(bytes.Clone(packets[i]))
		if ok != deliver || !bytes.Equal(p, want) {
			t.Fatalf("packet %d delivered=%t length=%d", i, ok, len(p))
		}
	}
	check(1, false, nil)
	check(1, false, nil)
	check(2, true, []byte("next"))
	check(0, true, large)
	check(2, false, nil)
	check(3, false, nil)
	check(5, true, nil)
	for range 65 {
		send([]byte("later"))
	}
	check(len(packets)-1, true, []byte("later"))
	check(4, false, nil)
	tx.seq = 1<<32 - 2
	if tx.write(large) == nil {
		t.Fatal("exceeded key use limit")
	}
}

func TestDatagramParallel(t *testing.T) {
	t.Parallel()
	ln, udp := listenPair(t)
	hub := &datagramHub{packets: true, socket: udp}
	f := fixtureWithHub(t, ln, 32, nil, nil, hub)
	f.check(t)
	results := make(chan error, 16)
	for i := range 16 {
		go func() {
			c := startFlow(t.Context(), f.client, true)
			defer c.Close()
			for j := range 24 {
				if err := roundTrip(c, 1100+(i*37+j*13)%900); err != nil {
					results <- err
					return
				}
			}
			results <- nil
		}()
	}
	for range 16 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if f.dials.Load() != 16 || f.handshakes.Load() != 1 {
		t.Fatal("unexpected dial count")
	}
}
