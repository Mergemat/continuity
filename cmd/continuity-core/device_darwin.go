package main

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"runtime"
	"time"

	"github.com/Mergemat/continuity/internal/packet"
	"golang.org/x/sys/unix"
)

// utun uses a four-byte network-order address family before each packet.
type device struct {
	file *os.File
	rx   [4 + packet.MTU + 1]byte
	tx   [4 + packet.MTU]byte
}

func inherited() (packet.Device, error) {
	kind, err := unix.GetsockoptInt(3, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || kind != unix.SOCK_DGRAM {
		return nil, errors.New("expected an inherited datagram device on fd 3")
	}
	if err := unix.SetNonblock(3, true); err != nil {
		return nil, err
	}
	unix.CloseOnExec(3)
	return &device{file: os.NewFile(3, "utun")}, nil
}
func (d *device) Close() error { return d.file.Close() }
func (d *device) Read(b []byte) (int, error) {
	for {
		n, err := d.file.Read(d.rx[:])
		if err != nil {
			return 0, err
		}
		if n < 5 || n > 4+packet.MTU || n-4 > len(b) {
			continue
		}
		family := binary.BigEndian.Uint32(d.rx[:4])
		v := d.rx[4] >> 4
		if family == unix.AF_INET && v == 4 || family == unix.AF_INET6 && v == 6 {
			return copy(b, d.rx[4:n]), nil
		}
	}
}
func (d *device) Write(b []byte) (int, error) {
	if len(b) == 0 || len(b) > packet.MTU {
		return 0, io.ErrShortBuffer
	}
	switch b[0] >> 4 {
	case 4:
		binary.BigEndian.PutUint32(d.tx[:4], unix.AF_INET)
	case 6:
		binary.BigEndian.PutUint32(d.tx[:4], unix.AF_INET6)
	default:
		return 0, errors.New("invalid IP version")
	}
	copy(d.tx[4:], b)
	// A full Darwin datagram queue can report ENOBUFS instead of
	// EAGAIN. Retry only zero-byte writes within a bounded budget.
	// Track elapsed time only on the slow path. A descheduled reader
	// may take longer than a few dozen scheduler turns to drain a burst.
	var until time.Time
	var n int
	var err error
	for attempt := 0; ; attempt++ {
		n, err = d.file.Write(d.tx[:len(b)+4])
		if n != 0 || !errors.Is(err, unix.ENOBUFS) {
			break
		}
		if attempt == 0 {
			until = time.Now().Add(250 * time.Millisecond)
		} else if !time.Now().Before(until) {
			break
		}
		if attempt < 8 {
			runtime.Gosched()
		} else {
			time.Sleep(time.Millisecond)
		}
	}
	if err == nil && n != len(b)+4 {
		err = io.ErrShortWrite
	}
	return max(0, n-4), err
}
