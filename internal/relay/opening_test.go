package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

// Exercise both the normal HTTP/2 buffer and reads that split either
// record. A request body may be pulled before the app has sent a byte.
func TestOpeningPipe(t *testing.T) {
	for _, early := range []bool{true, false} {
		for _, size := range []int{1, 9, 10, 128, 16 << 10} {
			synctest.Test(t, func(t *testing.T) {
				prefix, first, second := []byte("OPEN-data"), bytes.Repeat([]byte{1}, pendingWindow), []byte("next")
				r, w := openingPipe(prefix)
				defer r.Close()
				send := func() {
					defer w.Close()
					for _, b := range [][]byte{first, second} {
						if n, err := w.Write(b); err != nil || n != len(b) {
							t.Errorf("write %d: %v", n, err)
							return
						}
					}
				}
				if early {
					go send()
					synctest.Wait()
				}
				buf := make([]byte, size)
				n, err := r.Read(buf)
				want := len(prefix)
				if early {
					want += len(first)
				}
				if n != min(size, want) || err != nil {
					t.Fatalf("early=%t size=%d first read %d, %v", early, size, n, err)
				}
				if !early {
					go send()
				}
				rest, err := io.ReadAll(r)
				if err != nil || !bytes.Equal(append(buf[:n], rest...), bytes.Join([][]byte{prefix, first, second}, nil)) {
					t.Fatalf("early=%t size=%d changed the stream: %v", early, size, err)
				}
			})
		}
	}
}

func TestOpeningPipeCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, w := openingPipe([]byte("OPEN"))
		defer w.Close()
		done := make(chan error, 1)
		go func() { _, err := w.Write([]byte("data")); done <- err }()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("writer returned before the body was consumed")
		default:
		}
		r.Close()
		if err := <-done; !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal(err)
		}
	})
}

func TestServerFirstFlow(t *testing.T) {
	server, peer := tcpPair(t)
	f := newFixture(t, 4, func(context.Context, netip.AddrPort, bool) (io.ReadWriteCloser, error) { return server, nil })
	f.check(t)
	c := startFlow(t.Context(), f.client, false)
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(peer, "hello"); err != nil {
		t.Fatal(err)
	}
	var msg [5]byte
	if _, err := io.ReadFull(c, msg[:]); err != nil || string(msg[:]) != "hello" {
		t.Fatalf("waiting for server greeting: %q %v", msg, err)
	}
	if _, err := io.WriteString(c, "reply"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(peer, msg[:]); err != nil || string(msg[:]) != "reply" {
		t.Fatalf("reply: %q %v", msg, err)
	}
}
