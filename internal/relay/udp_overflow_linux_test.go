//go:build !android

package relay

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

func TestUDPReceiveOverflow(t *testing.T) {
	peer := localUDP(t)
	c, err := net.DialUDP("udp4", nil, peer.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetReadBuffer(4096); err != nil {
		t.Fatal(err)
	}
	meta := enableUDPMetadata(c)
	if !meta.overflow {
		t.Skip("SO_RXQ_OVFL unavailable")
	}
	if err := peer.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	dst := c.LocalAddr().(*net.UDPAddr)
	send := func(p []byte) {
		t.Helper()
		if n, err := peer.WriteToUDP(p, dst); err != nil || n != len(p) {
			t.Fatalf("send n=%d err=%v", n, err)
		}
	}

	// No concurrent reader. The exact number that fit depends on the
	// kernel's buffer accounting, so derive losses from the drained backlog.
	const burst = 128
	var packet, buf [1024]byte
	for i := range burst {
		packet[0] = byte(i)
		send(packet[:])
	}
	if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	drained := 0
	for drained < burst {
		n, sample, err := meta.read(c, buf[:])
		if drained > 0 && errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
		if err != nil || n != len(packet) || buf[0] != byte(drained) || !sample.tracked || sample.dropped != 0 {
			t.Fatalf("backlog %d: n=%d id=%d tracked=%t dropped=%d err=%v", drained, n, buf[0], sample.tracked, sample.dropped, err)
		}
		drained++
		if err := c.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
	}
	if drained == burst {
		t.Fatal("expected receive queue overflow")
	}

	// Linux snapshots the cumulative drop count on successful enqueue.
	// Only the first new probe should contribute to the reported delta.
	if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for i, want := range []uint32{uint32(burst - drained), 0} {
		id := byte(burst + i)
		send([]byte{id})
		n, sample, err := meta.read(c, buf[:])
		if err != nil || n != 1 || buf[0] != id || !sample.tracked || sample.dropped != want {
			t.Fatalf("probe %d: n=%d id=%d tracked=%t dropped=%d want=%d err=%v", i, n, buf[0], sample.tracked, sample.dropped, want, err)
		}
	}
}
