//go:build !android

package relay

import (
	"encoding/binary"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// Enable each option independently before the first exchange. Timestamp
// activation can briefly understate the age of early arrivals.
func enableUDPMetadata(c *net.UDPConn) udpMetadata {
	var m udpMetadata
	raw, err := c.SyscallConn()
	if err != nil {
		return m
	}
	if err := raw.Control(func(fd uintptr) {
		m.timestamped = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1) == nil
		m.overflow = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RXQ_OVFL, 1) == nil
	}); err != nil {
		return udpMetadata{}
	}
	return m
}

// Use the normal read path when logging is off or the options are unavailable.
// The caller keeps an extra payload byte to detect oversized replies.
func (m *udpMetadata) read(c *net.UDPConn, b []byte) (int, udpReadSample, error) {
	if !m.timestamped && !m.overflow {
		n, err := c.Read(b)
		return n, udpReadSample{}, err
	}
	var control [128]byte
	n, size, flags, _, err := c.ReadMsgUDPAddrPort(b, control[:])
	if err != nil {
		return 0, udpReadSample{}, err
	}
	return n, m.parse(control[:size], flags, time.Now()), nil
}

func (m *udpMetadata) parse(control []byte, flags int, now time.Time) udpReadSample {
	if flags&unix.MSG_CTRUNC != 0 {
		return udpReadSample{}
	}
	var stamp, counter []byte
	for len(control) > 0 {
		if len(control) < unix.CmsgLen(0) {
			return udpReadSample{}
		}
		h, data, rest, err := unix.ParseOneSocketControlMessage(control)
		if err != nil {
			return udpReadSample{}
		}
		control = rest
		if h.Level != unix.SOL_SOCKET {
			continue
		}
		switch h.Type {
		case unix.SCM_TIMESTAMPNS:
			if stamp != nil || len(data) != 2*unix.SizeofLong {
				return udpReadSample{}
			}
			stamp = data
		case unix.SO_RXQ_OVFL:
			if counter != nil || len(data) != 4 {
				return udpReadSample{}
			}
			counter = data
		}
	}
	// A truncated or malformed control message must never advance the baseline.
	r := udpReadSample{tracked: m.overflow}
	if m.timestamped && stamp != nil {
		r.age, r.known = udpQueueAge(stamp, now)
	}
	if m.overflow && counter != nil {
		total := binary.NativeEndian.Uint32(counter)
		// Subtraction in uint32 handles wrap. Ignore older snapshots
		// rather than charging nearly 2^32 drops for one late report.
		if delta := total - m.last; delta < 1<<31 {
			r.dropped, m.last = delta, total
		}
	}
	return r
}

// SO_TIMESTAMPNS uses CLOCK_REALTIME. The interval includes kernel processing
// and scheduling up to the read, and can be skewed by wall clock adjustments.
func udpQueueAge(stamp []byte, now time.Time) (time.Duration, bool) {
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
