package relay

import (
	"bytes"
	"errors"
	"net"
	"os"
	"runtime"
	"testing"
	"time"
)

func TestUDPAgeSocket(t *testing.T) {
	upstream := localUDP(t)
	c, err := net.DialUDP("udp4", nil, upstream.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	dst := c.LocalAddr().(*net.UDPAddr)
	var buf [maxPayload + 1]byte
	var meta udpMetadata
	readUDPAge := func(c *net.UDPConn, data []byte) (int, time.Duration, bool, error) {
		n, sample, err := meta.read(c, data)
		return n, sample.age, sample.known, err
	}
	// An unstamped datagram must still be delivered exactly once.
	if _, err := upstream.WriteToUDP([]byte{7}, dst); err != nil {
		t.Fatal(err)
	}
	if n, age, ok, err := readUDPAge(c, buf[:]); err != nil || n != 1 || buf[0] != 7 || ok || age != 0 {
		t.Fatalf("before opt-in: n=%d age=%v ok=%t err=%v", n, age, ok, err)
	}

	meta = enableUDPMetadata(c)
	enabled := meta.timestamped
	if enabled && runtime.GOOS != "linux" {
		t.Fatalf("unexpected timestamp support on %s", runtime.GOOS)
	}
	// Include one oversize sentinel, a truncated datagram, and a subsequent
	// small reply to catch reads that retry or leave data pending.
	sizes := []int{maxPayload, maxPayload + 1, 0, 4}
	if enabled {
		sizes = append(sizes, maxPayload+64, 3)
	}
	start := time.Now()
	for i, size := range sizes {
		if _, err := upstream.WriteToUDP(bytes.Repeat([]byte{byte(i + 1)}, size), dst); err != nil {
			t.Fatal(err)
		}
	}
	for i, size := range sizes {
		n, age, ok, err := readUDPAge(c, buf[:])
		want := bytes.Repeat([]byte{byte(i + 1)}, min(size, len(buf)))
		if err != nil || n != len(want) || !bytes.Equal(buf[:n], want) {
			t.Fatalf("datagram %d size=%d: n=%d err=%v", i, size, n, err)
		}
		if ok != enabled || !ok && age != 0 || ok && (age < 0 || age > time.Since(start)+time.Second) {
			t.Fatalf("datagram %d: age=%v ok=%t", i, age, ok)
		}
	}
	if enabled {
		// The first arrivals can get stamps close to dequeue while Linux
		// activates timestamping. Check a held packet on the warmed socket.
		time.Sleep(10 * time.Millisecond)
		if _, err := upstream.WriteToUDP([]byte{8}, dst); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
		if n, age, ok, err := readUDPAge(c, buf[:]); err != nil || n != 1 || buf[0] != 8 || !ok || age < 5*time.Millisecond {
			t.Fatalf("warmed packet: n=%d age=%v ok=%t err=%v", n, age, ok, err)
		}
	}
	if err := c.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, age, ok, err := readUDPAge(c, buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) || n != 0 || age != 0 || ok {
		t.Fatalf("deadline: n=%d age=%v ok=%t err=%v", n, age, ok, err)
	}
	c.Close()
	if enableUDPMetadata(c) != (udpMetadata{}) {
		t.Fatal("enabled timestamps on a closed socket")
	}
	if n, age, ok, err := readUDPAge(c, buf[:]); !errors.Is(err, net.ErrClosed) || n != 0 || age != 0 || ok {
		t.Fatalf("closed: n=%d age=%v ok=%t err=%v", n, age, ok, err)
	}
}
