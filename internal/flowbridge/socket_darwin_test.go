package flowbridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"syscall"
)

type flow struct {
	dst netip.AddrPort
	udp bool
}

type echo struct{ started chan flow }

func (e echo) Allow(dst netip.AddrPort, udp bool) bool {
	return dst.Port() != 999 && !(udp && dst.Port() == 998)
}

func (e echo) TCP(_ context.Context, c net.Conn, dst netip.AddrPort) {
	e.started <- flow{dst, false}
	io.Copy(c, c)
}

func (e echo) UDP(_ context.Context, c net.Conn, dst netip.AddrPort) {
	e.started <- flow{dst, true}
	var buf [2048]byte
	for {
		n, err := c.Read(buf[:])
		if err != nil {
			return
		}
		if _, err := c.Write(buf[:n]); err != nil {
			return
		}
	}
}

func pair(t *testing.T, kind int) [2]int {
	t.Helper()
	p, err := syscall.Socketpair(syscall.AF_UNIX, kind, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range p {
		syscall.CloseOnExec(fd)
	}
	return p
}

type harness struct {
	fd      int
	handler echo
	cancel  context.CancelFunc
	done    chan struct{}
}

func start(t *testing.T, limit int) *harness {
	t.Helper()
	p := pair(t, syscall.SOCK_DGRAM)
	control, err := Open(p[0])
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	h := &harness{fd: p[1], handler: echo{make(chan flow, limit+1)}, cancel: cancel, done: make(chan struct{})}
	ready := make(chan struct{})
	go func() {
		defer close(h.done)
		if err := ServeReady(ctx, control, h.handler, limit, func() { close(ready) }); err != nil {
			t.Error(err)
		}
	}()
	t.Cleanup(func() { h.stop(t); syscall.Close(h.fd) })
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("missing readiness")
	}
	return h
}

func (h *harness) stop(t *testing.T) {
	t.Helper()
	h.cancel()
	select {
	case <-h.done:
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation left flows running")
	}
}

func header(proto byte, dst string) []byte {
	d := netip.MustParseAddrPort(dst)
	return append(binary.BigEndian.AppendUint16([]byte{1, proto}, d.Port()), d.Addr().AsSlice()...)
}

func (h *harness) send(t *testing.T, b []byte, fds ...int) {
	t.Helper()
	var rights []byte
	if len(fds) > 0 {
		rights = syscall.UnixRights(fds...)
	}
	err := syscall.Sendmsg(h.fd, b, rights, nil, 0)
	for _, fd := range fds {
		syscall.Close(fd)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func (h *harness) request(t *testing.T, kind int, b []byte, want byte) *net.UnixConn {
	t.Helper()
	p := pair(t, kind)
	peer, _, err := socket(p[0])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	if err := peer.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	h.send(t, b, p[1])
	var ack [1]byte
	if _, err := io.ReadFull(peer, ack[:]); err != nil || ack[0] != want {
		t.Fatalf("ack=%d err=%v, want %d", ack[0], err, want)
	}
	return peer
}

func TestManagedFlows(t *testing.T) {
	h := start(t, 2)
	for _, tc := range []struct {
		kind  int
		proto byte
		dst   string
	}{
		{syscall.SOCK_STREAM, 6, "192.0.2.55:443"},
		{syscall.SOCK_DGRAM, 17, "[2001:db8::123]:1234"},
	} {
		c := h.request(t, tc.kind, header(tc.proto, tc.dst), 1)
		select {
		case got := <-h.handler.started:
			if got != (flow{netip.MustParseAddrPort(tc.dst), tc.proto == 17}) {
				t.Fatalf("wrong flow %+v", got)
			}
		case <-time.After(time.Second):
			t.Fatal("did not dispatch flow")
		}
		payloads := [][]byte{[]byte("hello"), bytes.Repeat([]byte("abc"), 400)}
		for _, data := range payloads {
			if _, err := c.Write(data); err != nil {
				t.Fatal(err)
			}
		}
		for _, data := range payloads {
			buf := make([]byte, 2048)
			var n int
			var err error
			if tc.proto == 17 {
				n, err = c.Read(buf)
			} else {
				n, err = io.ReadFull(c, buf[:len(data)])
			}
			if err != nil || !bytes.Equal(buf[:n], data) {
				t.Fatal("payload or datagram boundary changed", n, err)
			}
		}
	}
	// Both transports share a limit. Both handlers are now blocked reading.
	h.request(t, syscall.SOCK_STREAM, header(6, "192.0.2.1:443"), 0)
	h.request(t, syscall.SOCK_DGRAM, header(17, "192.0.2.1:443"), 0)
	h.stop(t)
}

func TestRejectFlow(t *testing.T) {
	h := start(t, 1)
	valid := header(6, "192.0.2.1:443")
	for _, tc := range []struct {
		name string
		kind int
		b    []byte
	}{
		{"short", syscall.SOCK_STREAM, valid[:7]},
		{"extra", syscall.SOCK_STREAM, append(header(6, "192.0.2.3:443"), 1)},
		{"truncated", syscall.SOCK_STREAM, append(header(6, "[2001:db8::1]:443"), make([]byte, 200)...)},
		{"version", syscall.SOCK_STREAM, append([]byte{2}, valid[1:]...)},
		{"network", syscall.SOCK_STREAM, header(1, "192.0.2.1:443")},
		{"zero", syscall.SOCK_STREAM, header(6, "192.0.2.1:0")},
		{"tcpDNS", syscall.SOCK_STREAM, header(6, "192.0.2.1:53")},
		{"udpDNS", syscall.SOCK_DGRAM, header(17, "[2001:db8::1]:53")},
		{"mapped", syscall.SOCK_STREAM, header(6, "[::ffff:192.0.2.1]:443")},
		{"unspecified", syscall.SOCK_STREAM, header(6, "[::]:443")},
		{"multicast", syscall.SOCK_DGRAM, header(17, "224.0.0.1:443")},
		{"zone", syscall.SOCK_DGRAM, append(header(17, "[2001:db8::1]:443"), "%en0"...)},
		{"tcpPolicy", syscall.SOCK_STREAM, header(6, "192.0.2.1:999")},
		{"udpPolicy", syscall.SOCK_DGRAM, header(17, "192.0.2.1:998")},
		{"tcpOverDatagram", syscall.SOCK_DGRAM, valid},
		{"udpOverStream", syscall.SOCK_STREAM, header(17, "192.0.2.1:443")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := h.request(t, tc.kind, tc.b, 0)
			if tc.kind == syscall.SOCK_STREAM {
				expectEOF(t, c)
			}
		})
	}
	select {
	case got := <-h.handler.started:
		t.Fatalf("dispatched rejected flow %+v", got)
	default:
	}
	h.request(t, syscall.SOCK_STREAM, valid, 1)
}

func expectEOF(t *testing.T, c net.Conn) {
	t.Helper()
	if n, err := c.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("descriptor left open, n=%d err=%v", n, err)
	}
}

func TestRejectControl(t *testing.T) {
	p := pair(t, syscall.SOCK_STREAM)
	defer syscall.Close(p[1])
	if c, err := Open(p[0]); err == nil {
		c.Close()
		t.Fatal("accepted stream control")
	}
	for _, kind := range []int{syscall.SOCK_STREAM, syscall.SOCK_DGRAM} {
		fd, err := syscall.Socket(syscall.AF_UNIX, kind, 0)
		if err != nil {
			t.Fatal(err)
		}
		if c, _, err := socket(fd); err == nil {
			c.Close()
			t.Fatal("accepted unconnected socket")
		}
		if _, _, err := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); err != syscall.EBADF {
			t.Fatal("unconnected socket not closed", err)
		}
	}
}

func TestRejectedRightsAreClosed(t *testing.T) {
	h := start(t, 1)
	valid := header(6, "192.0.2.1:443")
	h.send(t, valid)
	var peers []*net.UnixConn
	var fds []int
	for range 8 {
		p := pair(t, syscall.SOCK_STREAM)
		c, _, err := socket(p[0])
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		peers = append(peers, c)
		fds = append(fds, p[1])
	}
	h.send(t, valid, fds...)
	for _, c := range peers {
		expectEOF(t, c)
	}

	// A pipe must receive no reply even when its descriptor is writable.
	var pipe [2]int
	if err := syscall.Pipe(pipe[:]); err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(pipe[0])
	if err := syscall.SetNonblock(pipe[0], true); err != nil {
		t.Fatal(err)
	}
	h.send(t, valid, pipe[1])
	// The next acknowledged datagram is a barrier for synchronous rejections.
	h.request(t, syscall.SOCK_STREAM, valid, 1)
	var b [1]byte
	if n, err := syscall.Read(pipe[0], b[:]); n != 0 || err != nil {
		t.Fatalf("unexpected pipe reply or leaked descriptor n=%d err=%v", n, err)
	}
}

func TestFlowSlotReused(t *testing.T) {
	h := start(t, 1)
	valid := header(6, "192.0.2.1:443")
	c := h.request(t, syscall.SOCK_STREAM, valid, 1)
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	expectEOF(t, c)
	h.request(t, syscall.SOCK_DGRAM, header(17, "[2001:db8::2]:443"), 1)
}

func TestRejectionCannotBlockControl(t *testing.T) {
	h := start(t, 1)
	p := pair(t, syscall.SOCK_STREAM)
	defer syscall.Close(p[0])
	if err := syscall.SetNonblock(p[1], true); err != nil {
		t.Fatal(err)
	}
	var buf [4096]byte
	for {
		_, err := syscall.Write(p[1], buf[:])
		if errors.Is(err, syscall.EWOULDBLOCK) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	// No reader drains this socket. Rejecting it must not prevent the next
	// valid registration from completing.
	h.send(t, header(6, "192.0.2.1:53"), p[1])
	h.request(t, syscall.SOCK_STREAM, header(6, "192.0.2.1:443"), 1)
}
