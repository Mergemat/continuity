//go:build unix

package main

import (
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestReplyBufferInvalid(t *testing.T) {
	for _, kib := range []int{-1, 1, 31, 33, 96, 255, 257, 1 << 30} {
		err := serve(t.Context(), "", "", "", "", false, false, "", false, kib)
		if err == nil || !strings.Contains(err.Error(), "-reply-buffer-kib") {
			t.Errorf("invalid size %d reached startup: %v", kib, err)
		}
	}
}

func replyReceiveBuffer(t *testing.T, c *net.UDPConn) int {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var size int
	var optErr error
	if err := raw.Control(func(fd uintptr) {
		size, optErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
	}); err != nil {
		t.Fatal(err)
	}
	if optErr != nil {
		t.Fatal(optErr)
	}
	return size
}

func TestReplyBufferLoopback(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	initial := replyReceiveBuffer(t, echo)
	addr := echo.LocalAddr().(*net.UDPAddr)
	for _, kib := range []int{0, 32, 64, 128, 256} {
		t.Run(strconv.Itoa(kib), func(t *testing.T) {
			// Compare against a reference socket because kernels can double
			// or cap a requested SO_RCVBUF.
			ref, err := net.DialUDP("udp4", nil, addr)
			if err != nil {
				t.Fatal(err)
			}
			defer ref.Close()
			if kib != 0 {
				if err := ref.SetReadBuffer(kib * 1024); err != nil {
					t.Fatal(err)
				}
			}
			c, err := dialReplyUDP(addr, kib)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if got, want := replyReceiveBuffer(t, c), replyReceiveBuffer(t, ref); got != want {
				t.Fatalf("effective buffer %d, want %d", got, want)
			}
			if replyReceiveBuffer(t, echo) != initial {
				t.Fatal("echo listener buffer changed")
			}
			if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := echo.WriteToUDP([]byte{42}, c.LocalAddr().(*net.UDPAddr)); err != nil {
				t.Fatal(err)
			}
			var b [2]byte
			if n, err := c.Read(b[:]); err != nil || n != 1 || b[0] != 42 {
				t.Fatalf("reply n=%d err=%v", n, err)
			}
		})
	}
}
