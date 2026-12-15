//go:build !android

package relay

import (
	"encoding/binary"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestUDPAgeOption(t *testing.T) {
	c := localUDP(t)
	if enableUDPMetadata(c).timestamped {
		return
	}
	// Distinguish a missing or restricted socket option from a broken
	// enable path. The ordinary receive behavior is tested in either case.
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var optErr error
	if err := raw.Control(func(fd uintptr) {
		optErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1)
	}); err != nil {
		t.Fatal(err)
	}
	if optErr != nil {
		t.Skipf("SO_TIMESTAMPNS unavailable: %v", optErr)
	}
	t.Fatal("enableUDPMetadata failed with SO_TIMESTAMPNS available")
}

func TestUDPAgeParse(t *testing.T) {
	now := time.Unix(101, 17)
	parseUDPAge := func(b []byte, flags int, now time.Time) (time.Duration, bool) {
		r := (&udpMetadata{timestamped: true}).parse(b, flags, now)
		return r.age, r.known
	}
	message := func(ts unix.Timespec) []byte {
		t.Helper()
		h := unix.Cmsghdr{Level: unix.SOL_SOCKET, Type: unix.SCM_TIMESTAMPNS}
		h.SetLen(unix.CmsgLen(binary.Size(ts)))
		control := make([]byte, unix.CmsgSpace(binary.Size(ts)))
		if _, err := binary.Encode(control, binary.NativeEndian, h); err != nil {
			t.Fatal(err)
		}
		if _, err := binary.Encode(control[unix.CmsgLen(0):], binary.NativeEndian, ts); err != nil {
			t.Fatal(err)
		}
		return control
	}
	stamp := message(unix.Timespec{Sec: 100, Nsec: 999999997})
	pkt := unix.PktInfo4(&unix.Inet4Pktinfo{})
	for _, control := range [][]byte{stamp, slices.Concat(pkt, stamp), slices.Concat(stamp, pkt)} {
		for _, flags := range []int{0, unix.MSG_TRUNC} {
			if age, ok := parseUDPAge(control, flags, now); !ok || age != 20*time.Nanosecond {
				t.Fatalf("flags=%d: age=%v ok=%t", flags, age, ok)
			}
		}
	}
	if age, ok := parseUDPAge(message(unix.Timespec{Sec: 101, Nsec: 17}), 0, now); !ok || age != 0 {
		t.Fatalf("equal timestamps: age=%v ok=%t", age, ok)
	}
	if age, ok := parseUDPAge(stamp, unix.MSG_CTRUNC, now); ok || age != 0 {
		t.Fatalf("truncated control: age=%v ok=%t", age, ok)
	}

	// A well-formed header with the wrong payload size is also invalid.
	short := slices.Clone(stamp)
	h := unix.Cmsghdr{Level: unix.SOL_SOCKET, Type: unix.SCM_TIMESTAMPNS}
	h.SetLen(unix.CmsgLen(unix.SizeofLong))
	if _, err := binary.Encode(short, binary.NativeEndian, h); err != nil {
		t.Fatal(err)
	}
	for name, control := range map[string][]byte{
		"missing":          nil,
		"unrelated":        pkt,
		"short header":     stamp[:unix.CmsgLen(0)-1],
		"short data":       stamp[:len(stamp)-1],
		"wrong size":       short[:h.Len],
		"bad header":       make([]byte, unix.CmsgLen(0)),
		"bad tail":         slices.Concat(stamp, []byte{1}),
		"duplicate":        slices.Concat(stamp, stamp),
		"zero":             message(unix.Timespec{}),
		"negative seconds": message(unix.Timespec{Sec: -1}),
		"negative nanos":   message(unix.Timespec{Sec: 100, Nsec: -1}),
		"large nanos":      message(unix.Timespec{Sec: 100, Nsec: 1e9}),
		"future seconds":   message(unix.Timespec{Sec: 102}),
		"future nanos":     message(unix.Timespec{Sec: 101, Nsec: 18}),
	} {
		if age, ok := parseUDPAge(control, 0, now); ok || age != 0 {
			t.Errorf("%s: age=%v ok=%t", name, age, ok)
		}
	}
}

func TestUDPSocketDropDelta(t *testing.T) {
	control := func(value uint32) []byte {
		t.Helper()
		c := make([]byte, unix.CmsgSpace(4))
		h := unix.Cmsghdr{Level: unix.SOL_SOCKET, Type: unix.SO_RXQ_OVFL}
		h.SetLen(unix.CmsgLen(4))
		if _, err := binary.Encode(c, binary.NativeEndian, h); err != nil {
			t.Fatal(err)
		}
		binary.NativeEndian.PutUint32(c[unix.CmsgLen(0):], value)
		return c
	}
	now := time.Unix(101, 0)
	var disabled udpMetadata
	if got := disabled.parse(control(10), 0, now); got != (udpReadSample{}) || disabled.last != 0 {
		t.Fatal("disabled overflow accounting changed state")
	}
	m := udpMetadata{overflow: true}
	check := func(c []byte, flags int, valid bool, delta, total uint32) {
		t.Helper()
		s := m.parse(c, flags, now)
		if s != (udpReadSample{tracked: valid, dropped: delta}) || m.last != total {
			t.Fatalf("sample=%+v baseline=%d, want tracked=%t dropped=%d baseline=%d", s, m.last, valid, delta, total)
		}
	}
	check(nil, 0, true, 0, 0)
	check(control(7), 0, true, 7, 7)
	check(control(7), 0, true, 0, 7)
	check(control(10), unix.MSG_CTRUNC, false, 0, 7)
	check(slices.Concat(control(11), []byte{1}), 0, false, 0, 7)
	check(slices.Concat(control(11), control(12)), 0, false, 0, 7)
	check(control(12)[:unix.CmsgLen(3)], 0, false, 0, 7)
	short := control(12)
	h := unix.Cmsghdr{Level: unix.SOL_SOCKET, Type: unix.SO_RXQ_OVFL}
	h.SetLen(unix.CmsgLen(3))
	if _, err := binary.Encode(short, binary.NativeEndian, h); err != nil {
		t.Fatal(err)
	}
	check(short, 0, false, 0, 7)
	check(slices.Concat(unix.PktInfo4(&unix.Inet4Pktinfo{}), control(13)), unix.MSG_TRUNC, true, 6, 13)
	check(control(11), 0, true, 0, 13)
	check(nil, 0, true, 0, 13)
	check(control(14), 0, true, 1, 14)
	m.last = ^uint32(0) - 1
	check(control(1), 0, true, 3, 1)
}
