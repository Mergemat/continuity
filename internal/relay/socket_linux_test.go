package relay

import (
	"net"
	"syscall"
	"testing"
	"time"
)

func TestAcceptedSocketQueue(t *testing.T) {
	lc := net.ListenConfig{Control: configureSocket}
	ln, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	peer, err := (gatewayListener{ln}).Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	raw, err := peer.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var low int
	var optErr error
	if err := raw.Control(func(fd uintptr) {
		low, optErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpNotSentLowat)
	}); err != nil {
		t.Fatal(err)
	}
	if optErr == syscall.ENOPROTOOPT {
		t.Skip("kernel does not offer TCP_NOTSENT_LOWAT")
	}
	if optErr != nil {
		t.Fatal(optErr)
	}
	if low != unsentLimit {
		t.Fatalf("accepted socket has low water mark %d, want %d", low, unsentLimit)
	}
}
