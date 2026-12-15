package continuity

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

func endpoints(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	a, err := net.DialTimeout("tcp4", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	b, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	a.SetDeadline(time.Now().Add(6 * time.Second))
	return a.(*net.TCPConn), b.(*net.TCPConn)
}

func bridgePair(t *testing.T, a, b Pair) (*net.TCPConn, *net.TCPConn, chan error) {
	t.Helper()
	left, client := endpoints(t)
	right, server := endpoints(t)
	ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
	t.Cleanup(cancel)
	done := make(chan error, 2)
	go func() { done <- a.Bridge(ctx, client) }()
	go func() { done <- b.Bridge(ctx, server) }()
	return left, right, done
}

func transfer(t *testing.T, src, dst *net.TCPConn, msg string) {
	t.Helper()
	if _, err := io.WriteString(src, msg); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, len(msg))
	if _, err := io.ReadFull(dst, b); err != nil {
		t.Fatal(err)
	}
	if string(b) != msg {
		t.Fatal("stream mismatch")
	}
}

func TestInteractive(t *testing.T) {
	for _, padding := range []bool{false, true} {
		for _, fault := range []string{"healthy", "dead standby", "dropped short request", "lost response", "mid-record cut", "idle then active"} {
			name := fault
			if padding {
				name = "padded/" + fault
			}
			t.Run(name, func(t *testing.T) {
				a, b := links(t)
				a.Padding, b.Padding = padding, padding
				a.Timeout = 250 * time.Millisecond
				b.Timeout = a.Timeout
				left, right, done := bridgePair(t, a, b)
				transfer(t, left, right, "first")
				transfer(t, right, left, "ready")
				switch fault {
				case "dead standby":
					a.Standby.NetConn().Close()
				case "dropped short request":
					for _, c := range []Pair{a, b} {
						w := c.Primary.NetConn().(*wire)
						w.drop.Store(true)
						w.holdClose.Store(true)
					}
				case "lost response":
					b.Primary.NetConn().(*wire).drop.Store(true)
				case "mid-record cut":
					a.Primary.NetConn().(*wire).cut.Store(true)
				case "idle then active":
					time.Sleep(2 * a.Timeout)
				}
				start := time.Now()
				transfer(t, left, right, "ping")
				transfer(t, right, left, "pong")
				t.Log("roundtrip", time.Since(start))
				transfer(t, left, right, string(bytes.Repeat([]byte("data"), 16384)))
				left.CloseWrite()
				if all, err := io.ReadAll(right); err != nil || len(all) != 0 {
					t.Fatalf("half close: %v, extra bytes %d", err, len(all))
				}
				transfer(t, right, left, "last response")
				right.CloseWrite()
				if all, err := io.ReadAll(left); err != nil || len(all) != 0 {
					t.Fatalf("end: %v, extra bytes %d", err, len(all))
				}
				for range 2 {
					if err := <-done; err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}

}
func TestSimultaneousTransfer(t *testing.T) {
	a, b := links(t)
	left, right, done := bridgePair(t, a, b)
	transfer(t, left, right, "start")
	transfer(t, right, left, "ok")
	a.Primary.NetConn().(*wire).cut.Store(true)
	b.Primary.NetConn().(*wire).cut.Store(true)
	input := [2][]byte{make([]byte, 4<<20), make([]byte, 3<<20)}
	for _, buf := range input {
		rand.Read(buf)
	}
	conns := []*net.TCPConn{left, right}
	sent := make(chan error, 2)
	type result struct {
		index int
		data  []byte
		err   error
	}
	received := make(chan result, 2)
	for i, c := range conns {
		go func() {
			_, err := c.Write(input[i])
			if err == nil {
				err = c.CloseWrite()
			}
			sent <- err
		}()
		go func() {
			buf, err := io.ReadAll(c)
			received <- result{1 - i, buf, err}
		}()
	}
	for range 2 {
		if err := <-sent; err != nil {
			t.Fatal(err)
		}
		r := <-received
		if r.err != nil || !bytes.Equal(input[r.index], r.data) {
			t.Fatalf("direction %d: %d bytes, error %v", r.index, len(r.data), r.err)
		}
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestBridgeCancel(t *testing.T) {
	a, _ := links(t)
	_, client := endpoints(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- a.Bridge(ctx, client) }()
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancellation reported as success")
		}
	case <-time.After(time.Second):
		t.Fatal("stuck on peer")
	}
}

func TestBridgeRejectsCrossedPaths(t *testing.T) {
	a, b := links(t)
	b.Primary, b.Standby = b.Standby, b.Primary
	left, right, done := bridgePair(t, a, b)
	left.Write([]byte("must never arrive"))
	for range 2 {
		if err := <-done; err == nil {
			t.Fatal("mismatched pairing accepted")
		}
	}
	data, _ := io.ReadAll(right)
	if len(data) != 0 {
		t.Fatal("data reached the wrong endpoint")
	}
}

func TestBridgeBlackout(t *testing.T) {
	a, b := links(t)
	a.Timeout = 150 * time.Millisecond
	b.Timeout = a.Timeout
	left, right, done := bridgePair(t, a, b)
	transfer(t, left, right, "initial")
	transfer(t, right, left, "reply")
	for _, c := range []Pair{a, b} {
		c.Primary.NetConn().(*wire).drop.Store(true)
		c.Standby.NetConn().(*wire).drop.Store(true)
	}
	left.Write([]byte("lost"))
	right.Write([]byte("lost"))
	for range 2 {
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("silent failure reported as success")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("blackout did not terminate the stream")
		}
	}
}
