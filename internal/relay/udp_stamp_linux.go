//go:build !android

package relay

import (
	"encoding/binary"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// Enable before the first exchange. Packets arriving during activation
// can have timestamps close to dequeue even after waiting in the socket.
func enableUDPAge(c *net.UDPConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var enabled bool
	err = raw.Control(func(fd uintptr) {
		enabled = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1) == nil
	})
	return err == nil && enabled
}

// Only for sockets with receive timing enabled. Keep the caller's extra
// payload byte for overflow detection even when a timestamp is unavailable.
func readUDPAge(c *net.UDPConn, b []byte) (n int, age time.Duration, ok bool, err error) {
	var control [128]byte
	n, size, flags, _, err := c.ReadMsgUDPAddrPort(b, control[:])
	if err != nil {
		return 0, 0, false, err
	}
	age, ok = parseUDPAge(control[:size], flags, time.Now())
	return n, age, ok, nil
}

// SO_TIMESTAMPNS uses CLOCK_REALTIME. The interval includes kernel processing
// and scheduling up to the read, and can be skewed by wall clock adjustments.
func parseUDPAge(control []byte, flags int, now time.Time) (time.Duration, bool) {
	if flags&unix.MSG_CTRUNC != 0 {
		return 0, false
	}
	var stamp []byte
	for len(control) > 0 {
		if len(control) < unix.CmsgLen(0) {
			return 0, false
		}
		h, data, rest, err := unix.ParseOneSocketControlMessage(control)
		if err != nil {
			return 0, false
		}
		control = rest
		if h.Level == unix.SOL_SOCKET && h.Type == unix.SCM_TIMESTAMPNS {
			if stamp != nil || len(data) != 2*unix.SizeofLong {
				return 0, false
			}
			stamp = data
		}
	}
	if stamp == nil {
		return 0, false
	}
	// The native timespec is two signed longs on Linux.
	var sec, nsec int64
	if unix.SizeofLong == 8 {
		sec = int64(binary.NativeEndian.Uint64(stamp))
		nsec = int64(binary.NativeEndian.Uint64(stamp[8:]))
	} else {
		sec = int64(int32(binary.NativeEndian.Uint32(stamp)))
		nsec = int64(int32(binary.NativeEndian.Uint32(stamp[4:])))
	}
	if sec <= 0 || sec > now.Unix() || nsec < 0 || nsec >= 1e9 {
		return 0, false
	}
	age := now.Sub(time.Unix(sec, nsec))
	if age < 0 {
		return 0, false
	}
	return age, true
}
