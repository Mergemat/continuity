package flowbridge

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"syscall"
)

type replyWriter struct {
	net.Conn
	write func([]byte) (int, error)
}

func (w replyWriter) Write(b []byte) (int, error) { return w.write(b) }

func TestUDPReplyBackpressure(t *testing.T) {
	full := &net.OpError{Op: "write", Net: "unixgram", Err: syscall.ENOBUFS}
	payload := []byte("reply")
	for _, tc := range []struct {
		name    string
		n       int
		err     error
		drain   bool
		cancel  bool
		wantN   int
		wantErr error
		wait    time.Duration
	}{
		{"drain", 0, full, true, false, len(payload), nil, 2 * time.Millisecond},
		{"busy", 0, full, false, false, 0, full, replyBudget},
		{"stop", 0, full, false, true, 0, context.Canceled, 500 * time.Microsecond},
		{"partial", 1, full, false, false, 1, full, 0},
		{"closed", 0, net.ErrClosed, false, false, 0, net.ErrClosed, 0},
		{"empty", 0, nil, false, false, 0, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.cancel {
					time.AfterFunc(tc.wait, cancel)
				}
				calls := 0
				w := replyWriter{write: func(b []byte) (int, error) {
					calls++
					if !bytes.Equal(b, payload) {
						t.Fatal("changed reply")
					}
					if tc.drain && calls == 3 {
						return len(b), nil
					}
					return tc.n, tc.err
				}}
				start := time.Now()
				n, err := (udpReplies{Conn: w, ctx: ctx}).Write(payload)
				elapsed := time.Since(start)
				if n != tc.wantN || !errors.Is(err, tc.wantErr) || elapsed != tc.wait || calls > 48 {
					t.Fatalf("got %d, %v after %v (%d writes)", n, err, elapsed, calls)
				}
			})
		})
	}
}

func TestUDPReplySocketDeadline(t *testing.T) {
	p := pair(t, syscall.SOCK_DGRAM)
	defer syscall.Close(p[0])
	raw, _, err := socket(p[1])
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if err := raw.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 1024)
	for {
		if _, err := raw.Write(b); errors.Is(err, syscall.ENOBUFS) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
	}
	conn := udpReplies{Conn: raw, ctx: t.Context()}
	if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Write(b); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("queue full: %d, %v", n, err)
	}
	if _, err := syscall.Read(p[0], b); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Write(b); n != len(b) || err != nil {
		t.Fatalf("after drain: %d, %v", n, err)
	}
}
