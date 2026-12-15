package packet

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

var _ net.PacketConn = (*udpConn)(nil)

const ingressPayload = 960

type captureUDP struct {
	deny
	opened      chan net.Conn
	diagnostics bool
}

func (h captureUDP) UDPDiagnosticsEnabled() bool              { return h.diagnostics }
func (captureUDP) Allow(_ netip.AddrPort, datagram bool) bool { return datagram }
func (h captureUDP) UDP(ctx context.Context, conn net.Conn, _ netip.AddrPort) {
	h.opened <- conn
	<-ctx.Done()
}

func (h captureUDP) conn(t testing.TB) net.Conn {
	t.Helper()
	select {
	case c := <-h.opened:
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("missing UDP flow")
		return nil
	}
}

func ingressStack(t testing.TB, port uint16, h Handler) (*channel.Endpoint, func(int)) {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	nic := channel.New(1, MTU, "")
	t.Cleanup(func() { s.Destroy(); nic.Close() })
	if err := s.CreateNIC(1, nic); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPromiscuousMode(1, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSpoofing(1, true); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	src := netip.MustParseAddrPort("192.0.2.1:40000")
	dst := netip.AddrPortFrom(netip.MustParseAddr("198.51.100.1"), port)
	ctx, cancel := context.WithCancel(t.Context())
	f := newFlows(ctx, h, 1)
	t.Cleanup(func() { cancel(); f.wg.Wait() })
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, f.udp).HandlePacket)
	inject := func(i int) {
		b := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+ingressPayload)
		ip := header.IPv4(b)
		ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(b)), TTL: 64,
			Protocol: uint8(udp.ProtocolNumber), SrcAddr: src.Addr(), DstAddr: dst.Addr()})
		ip.SetChecksum(^ip.CalculateChecksum())
		u := header.UDP(ip.Payload())
		u.Encode(&header.UDPFields{SrcPort: src.Port(), DstPort: dst.Port(), Length: uint16(len(u))})
		binary.BigEndian.PutUint16(u.Payload(), uint16(i))
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		nic.InjectInbound(ipv4.ProtocolNumber, pkt)
		pkt.DecRef()
	}
	return nic, inject
}

// Exercise the real forwarder without an external socket. The handler
// deliberately does not drain the endpoint until the entire burst arrives.
func TestUDPIngress(t *testing.T) {
	h := captureUDP{opened: make(chan net.Conn, 1), diagnostics: true}
	nic, inject := ingressStack(t, 3478, h)
	const offered = 720
	for i := range offered {
		inject(i)
	}
	queued := time.Now()
	c := h.conn(t)
	ingress := c.(interface {
		UDPIngress() (uint64, uint64, uint64)
		MaxUDPQueueWait() time.Duration
	})
	if ingress.MaxUDPQueueWait() != 0 {
		t.Fatal("unread packets counted as reads")
	}
	received, dropped, closed := ingress.UDPIngress()
	if received != offered || dropped == 0 || dropped >= offered || closed != 0 {
		t.Fatal("unexpected burst accounting", received, dropped, closed)
	}
	t.Logf("offered=%d queued=%d overflow=%d", offered, received-dropped, dropped)
	if err := c.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	var b [ingressPayload]byte
	var timeout net.Error
	if _, err := c.Read(b[:]); !errors.As(err, &timeout) || !timeout.Timeout() || ingress.MaxUDPQueueWait() != 0 {
		t.Fatal("expired deadline consumed a queued packet", err)
	}
	if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	read := func(i int) {
		t.Helper()
		if n, err := c.Read(b[:]); err != nil || n != len(b) || int(binary.BigEndian.Uint16(b[:])) != i {
			t.Fatal("unexpected datagram", i, n, err)
		}
	}
	minWait := time.Since(queued)
	for i := range int(received - dropped) {
		read(i)
	}
	wait := ingress.MaxUDPQueueWait()
	if wait <= 0 || wait < minWait {
		t.Fatal("missing queued time", wait, minWait)
	}
	inject(offered)
	pc := c.(net.PacketConn)
	n, from, err := pc.ReadFrom(b[:])
	if err != nil || n != len(b) || int(binary.BigEndian.Uint16(b[:])) != offered || from == nil || from.String() != c.RemoteAddr().String() {
		t.Fatal("unexpected ReadFrom after draining", n, err)
	}
	if ingress.MaxUDPQueueWait() < wait {
		t.Fatal("maximum wait decreased")
	}
	if n, err := c.Write([]byte{1}); n != 1 || err != nil {
		t.Fatal("reply write", n, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	reply := nic.ReadContext(ctx)
	if reply == nil {
		t.Fatal("missing reply")
	}
	reply.DecRef()

	inject(offered + 1) // Leave one packet queued and unread at close.
	// A read shutdown leaves the endpoint registered. The next datagram
	// reaches that same socket and must count only as a closed-receiver drop.
	ep := c.(*udpConn).ep.Endpoint
	if err := ep.Shutdown(tcpip.ShutdownRead); err != nil {
		t.Fatal(err)
	}
	inject(offered + 2)
	if n, overflow, shut := ingress.UDPIngress(); n != offered+3 || overflow != dropped || shut != 1 {
		t.Fatal("overlapping drop counts", n, overflow, shut)
	}
	// Native samples the summary after closing the socket and joining readers.
	wait = ingress.MaxUDPQueueWait()
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatal("read after close", err)
	}
	if n, overflow, shut := ingress.UDPIngress(); n != offered+3 || overflow != dropped || shut != 1 || ingress.MaxUDPQueueWait() != wait {
		t.Fatal("close changed the final sample")
	}
}

func TestUDPDiagnosticsSelection(t *testing.T) {
	for _, tc := range []struct {
		name              string
		port              uint16
		optIn, hideMethod bool
	}{
		{"default", 3478, true, true},
		{"disabled", 3478, false, false},
		{"dns", 53, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := captureUDP{opened: make(chan net.Conn, 1), diagnostics: tc.optIn}
			var handler Handler = h
			if tc.hideMethod {
				handler = struct{ Handler }{h}
			}
			_, inject := ingressStack(t, tc.port, handler)
			inject(0)
			c := h.conn(t)
			if _, ok := c.(*gonet.UDPConn); !ok {
				t.Fatalf("unexpected diagnostics on %T", c)
			}
			var b [ingressPayload]byte
			if n, err := c.Read(b[:]); n != len(b) || err != nil {
				t.Fatal(n, err)
			}
		})
	}
}

func TestUDPIngressCloseWakesReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := captureUDP{opened: make(chan net.Conn, 1), diagnostics: true}
		_, inject := ingressStack(t, 3478, h)
		inject(0)
		c := h.conn(t).(*udpConn)
		// The first packet is queued before the relay opens its transport.
		const setup = 150 * time.Millisecond
		time.Sleep(setup)
		var b [ingressPayload]byte
		if _, err := c.Read(b[:]); err != nil {
			t.Fatal(err)
		}
		wait := c.MaxUDPQueueWait()
		if wait != setup {
			t.Fatalf("first packet age %s, want %s", wait, setup)
		}
		done := make(chan error, 1)
		go func() {
			_, err := c.Read(b[:])
			done <- err
		}()
		synctest.Wait()
		time.Sleep(time.Second)
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, io.EOF) || c.MaxUDPQueueWait() != wait {
			t.Fatal("close changed receive time or failed to wake reader", err)
		}
	})
}

type timestampEndpoint struct {
	tcpip.Endpoint
	result tcpip.ReadResult
	err    tcpip.Error
}

func (e *timestampEndpoint) Read(io.Writer, tcpip.ReadOptions) (tcpip.ReadResult, tcpip.Error) {
	return e.result, e.err
}

func TestUDPQueueWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source := &timestampEndpoint{}
		c := &udpConn{ep: udpEndpoint{Endpoint: source}}
		now := time.Now()
		older := now.Add(-time.Second)
		for _, tc := range []struct {
			at        time.Time
			has, peek bool
			err       tcpip.Error
			want      time.Duration
		}{
			{older, false, false, nil, 0},
			{time.Time{}, true, false, nil, 0},
			{now.Round(0).Add(time.Second), true, false, nil, 0},
			{older, true, true, nil, 0},
			{older, true, false, &tcpip.ErrWouldBlock{}, 0},
			{now.Round(0).Add(-time.Millisecond), true, false, nil, time.Millisecond},
			{older, true, false, nil, time.Second},
			{now, true, false, nil, time.Second},
			{older.Add(-time.Second), true, false, nil, 2 * time.Second},
		} {
			source.result = tcpip.ReadResult{Count: 1, Total: 1, ControlMessages: tcpip.ReceivableControlMessages{
				HasTimestamp: tc.has, Timestamp: tc.at,
			}}
			source.err = tc.err
			r, err := c.ep.Read(io.Discard, tcpip.ReadOptions{Peek: tc.peek})
			if err != tc.err || r.Count != 1 || c.MaxUDPQueueWait() != tc.want {
				t.Fatalf("got count=%d err=%v max=%s, want max=%s", r.Count, err, c.MaxUDPQueueWait(), tc.want)
			}
		}
		// Concurrent readers may race to publish a new high water mark.
		source.result.ControlMessages.Timestamp = now.Add(-3 * time.Second)
		for range 16 {
			go func() {
				c.ep.Read(io.Discard, tcpip.ReadOptions{})
				if c.MaxUDPQueueWait() != 3*time.Second {
					t.Error("concurrent read missed the maximum wait")
				}
			}()
		}
		synctest.Wait()
	})
}

// Compare the same in-memory IPv4/UDP delivery path with and without
// timestamp observation. Flow setup and shutdown are outside the loop.
// Each successful read adds one clock read and an atomic load, with a
// compare-and-swap only for a new maximum. In ten paired 400 ms runs on
// darwin/arm64, medians were 1065 ns plain and 1108.5 ns observed, both
// 8 allocations per packet. Remeasure on the target machine with
//
//	go test -run '^$' -bench '^BenchmarkUDPIngress$' -benchtime=400ms -benchmem -cpu=1 ./internal/packet
func BenchmarkUDPIngress(b *testing.B) {
	for _, tracked := range []bool{false, true} {
		name := "gonet"
		if tracked {
			name = "observed"
		}
		b.Run(name, func(b *testing.B) {
			h := captureUDP{opened: make(chan net.Conn, 1), diagnostics: tracked}
			_, inject := ingressStack(b, 3478, h)
			inject(0)
			c := h.conn(b)
			var data [ingressPayload]byte
			b.SetBytes(ingressPayload)
			b.ReportAllocs()
			for b.Loop() {
				if n, err := c.Read(data[:]); n != len(data) || err != nil {
					b.Fatal(n, err)
				}
				inject(1)
			}
		})
	}
}
