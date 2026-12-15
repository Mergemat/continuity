package main

import (
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Exercise the Darwin datagram queue without changing the host network.
func TestDeviceBackpressure(t *testing.T) {
	for _, drain := range []bool{true, false} {
		name := "stuck"
		if drain {
			name = "burst"
		}
		t.Run(name, func(t *testing.T) {
			fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, fd := range fds {
				unix.CloseOnExec(fd)
				if err := unix.SetNonblock(fd, true); err != nil {
					t.Fatal(err)
				}
			}
			d := device{file: os.NewFile(uintptr(fds[0]), "sender")}
			defer d.Close()
			reader := os.NewFile(uintptr(fds[1]), "reader")
			defer reader.Close()
			var b [1404]byte
			sent := 0
			for sent < 65536 {
				if _, e := unix.Write(fds[0], b[:]); errors.Is(e, unix.ENOBUFS) {
					break
				} else if e != nil {
					t.Fatal(e)
				}
				sent++
			}
			if sent == 65536 || sent == 0 {
				t.Fatal("could not fill queue")
			}
			packet := make([]byte, 1400)
			packet[0] = 0x45
			done := make(chan error, 1)
			start := time.Now()
			go func() { _, err := d.Write(packet); done <- err }()
			if drain {
				time.Sleep(90 * time.Millisecond)
				reader.SetReadDeadline(time.Now().Add(time.Second))
				for range sent + 1 {
					n, e := reader.Read(b[:])
					if e != nil || n != len(b) {
						t.Fatal("missing packet", n, e)
					}
				}
				if b[4] != 0x45 {
					t.Fatal("missing retried packet")
				}
			}
			select {
			case e := <-done:
				if drain && e != nil || !drain && !errors.Is(e, unix.ENOBUFS) {
					t.Fatal("queue result", e)
				}
				if !drain && time.Since(start) < 200*time.Millisecond {
					t.Fatal("budget too short")
				}
			case <-time.After(time.Second):
				t.Fatal("unbounded write")
			}
		})
	}
}
