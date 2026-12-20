package relay

import (
	"syscall"
	"testing"
	"time"
)

func TestUploadBacklogDarwin(t *testing.T) {
	c, peer := tcpPair(t)
	q := uploadBacklog(c)
	if q == nil || q.busy() {
		t.Fatal("new socket should be writable")
	}
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var low int
	var opt error
	if err := raw.Control(func(fd uintptr) {
		low, opt = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpNotSentLowat)
	}); err != nil || opt != nil || low != uploadLowWater {
		t.Fatalf("low water %d: %v %v", low, opt, err)
	}
	if err := peer.SetReadBuffer(4096); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _, _ = c.Write(make([]byte, 8<<20)) }()
	limit := time.Now().Add(2 * time.Second)
	for !q.busy() {
		if time.Now().After(limit) {
			t.Fatal("saturated socket did not apply backpressure")
		}
		time.Sleep(time.Millisecond)
	}
	c.Close()
	<-done
	if q.busy() || uploadBacklog(c) != nil {
		t.Fatal("closed socket retained a wait")
	}
}
