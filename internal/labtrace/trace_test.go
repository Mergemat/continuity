package labtrace

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func TestTimedProbe(t *testing.T) {
	id := ID{0: 3, 23: 71}
	p := bytes.Repeat([]byte{0x55}, 960)
	binary.BigEndian.PutUint16(p[32:34], 719)
	TagTimed(p, id, 44)
	if string(p[1:8]) != "CLUDP02" || binary.BigEndian.Uint16(p[32:34]) != 719 || [16]byte(p[34:50]) != [16]byte{} {
		t.Fatal("missing timed tag, damaged batch index or stale samples")
	}
	if _, _, ok := Times(p); ok {
		t.Fatal("unstamped request accepted as a reply")
	}
	if got, bit, ok := Parse(p); !ok || got != id || bit != 1<<44 {
		t.Fatal("missing request tag")
	}
	want := bytes.Clone(p)
	for _, pair := range [][2]time.Duration{{1, 1}, {15*time.Second + 17, 15*time.Second + 23}} {
		r, s := pair[0], pair[1]
		binary.BigEndian.PutUint64(want[34:42], uint64(r))
		binary.BigEndian.PutUint64(want[42:50], uint64(s))
		if !StampTimed(p, r, s) || !bytes.Equal(p, want) {
			t.Fatal("wrong sample encoding or modified payload")
		}
		if gotR, gotS, ok := Times(p); !ok || gotR != r || gotS != s {
			t.Fatal("wrong elapsed times", gotR, gotS)
		}
		if got, bit, ok := Parse(p); !ok || got != id || bit != 1<<44 {
			t.Fatal("missing reply tag")
		}
	}
}

func TestRejectTimedProbe(t *testing.T) {
	p := make([]byte, 960)
	TagTimed(p, ID{1}, 0)
	for _, pair := range [][2]time.Duration{{0, 0}, {0, 1}, {-1, 1}, {1, -1}, {2, 1}} {
		r, s := pair[0], pair[1]
		bad := bytes.Clone(p)
		if StampTimed(bad, r, s) || !bytes.Equal(bad, p) {
			t.Fatal("invalid sample changed request", r, s)
		}
		binary.BigEndian.PutUint64(bad[34:42], uint64(r))
		binary.BigEndian.PutUint64(bad[42:50], uint64(s))
		if _, _, ok := Times(bad); ok {
			t.Fatal("accepted invalid or overflowing duration", r, s)
		}
	}
	StampTimed(p, 1, 2)
	ordinary, badMagic, badIndex := bytes.Clone(p), bytes.Clone(p), bytes.Clone(p)
	Tag(ordinary, ID{1}, 0)
	badMagic[7] = '3'
	badIndex[0] = Count
	for _, bad := range [][]byte{nil, p[:7], p[:32], p[:50], p[:959], append(bytes.Clone(p), 0), badMagic, badIndex, ordinary} {
		before := bytes.Clone(bad)
		if _, _, ok := Times(bad); ok || StampTimed(bad, 3, 4) || !bytes.Equal(bad, before) {
			t.Fatal("accepted or altered non-timed payload", len(bad))
		}
		if _, _, ok := Parse(bad); ok != bytes.Equal(bad, ordinary) {
			t.Fatal("wrong receipt eligibility", len(bad))
		}
	}
}
