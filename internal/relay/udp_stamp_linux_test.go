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
	if enableUDPAge(c) {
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
	t.Fatal("enableUDPAge failed with SO_TIMESTAMPNS available")
}

func TestUDPAgeParse(t *testing.T) {
	now := time.Unix(101, 17)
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
