package relay

import (
	"crypto/tls"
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

// A peer with a closed receive window leaves data in the local TCP queue.
// Only sample this test's connected sockets, just as the TLS gateway does.
func TestSendQueue(t *testing.T) {
	client, server := tcpPair(t)
	if err := client.SetReadBuffer(4096); err != nil {
		t.Fatal(err)
	}
	if err := server.SetWriteBuffer(512 << 10); err != nil {
		t.Fatal(err)
	}
	queued := sendQueue(tls.Server(server, &tls.Config{}))
	if queued == nil || queued() != 0 {
		t.Fatal("expected an empty queue")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = server.Write(make([]byte, 1<<20))
	}()
	limit := time.Now().Add(2 * time.Second)
	for queued() <= queuedBytes {
		if time.Now().After(limit) {
			t.Fatal("no unsent bytes reported")
		}
		time.Sleep(time.Millisecond)
	}
	server.Close()
	<-done
	if queued() != 0 {
		t.Fatal("closed socket reported a backlog")
	}
}
