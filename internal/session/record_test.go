package session

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestPaddingBudget(t *testing.T) {
	for _, n := range []int{11, 15, 17, 29, 43, 75, 96, 111, 240, 480, 960, 1200, 1472, 4096, maxRecord - 1, maxRecord} {
		p := padding{credit: initialPadding}
		extra := 0
		for i := 1; i <= 4096; i++ {
			got := p.size(n)
			extra += got - n
			if got < n || got > maxRecord || p.credit < 0 || p.credit > maxBudget || extra > initialPadding+i*n/8 {
				t.Fatalf("size=%d record=%d output=%d extra=%d credit=%d", n, i, got, extra, p.credit)
			}
		}
	}
}

func TestCoverSurvivesSustainedTraffic(t *testing.T) {
	for n := recordHeader + frameHeader; n < maxRecord; n++ {
		// No accumulated credit. Every earlier record spent its full allowance.
		lo, hi := paddingRange(n, n/8, 0)
		if lo < n || hi > maxRecord || lo >= hi || hi-n > n/8 {
			t.Fatalf("no variation left for %d (%d..%d)", n, lo, hi)
		}
	}
	for _, pair := range [][2]int{{17, 29}, {43, 75}, {111, 197}, {267, 416}, {521, 835}, {1061, 1281}, {1483, 1883}} {
		lo, hi := paddingRange(pair[0], initialPadding, 0)
		l, h := paddingRange(pair[1], initialPadding, 0)
		if l != lo || h != hi || h == l {
			t.Fatalf("first writes distinguishable by range: %v", pair)
		}
	}
}

func TestRecordRoundTrip(t *testing.T) {
	p := padding{credit: initialPadding}
	b := bytes.Repeat([]byte{0xff}, maxRecord)
	first := frame{data, 1, []byte("a")}
	second := frame{data, 2, []byte("another flow")}
	raw := second.appendTo(first.appendTo(b[:recordHeader]))
	padded := p.seal(raw)
	if len(padded) <= len(raw) || !bytes.Equal(padded[len(raw):], make([]byte, len(padded)-len(raw))) {
		t.Fatal("unexpected padding or reused data")
	}
	body, err := readRecord(bytes.NewReader(padded), make([]byte, maxRecord))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []frame{first, second} {
		got, rest, err := nextFrame(body)
		if err != nil || got.kind != want.kind || got.id != want.id || !bytes.Equal(got.payload, want.payload) {
			t.Fatal("wrong flow record")
		}
		body = rest
	}
	if len(body) != 0 {
		t.Fatal("returned padding")
	}
}

func TestInvalidRecord(t *testing.T) {
	for _, bad := range [][2]int{{0, 0}, {4, 4}, {10, 10}, {11, 12}, {maxRecord + 1, 20}, {65535, 65535}, {24, 7}} {
		header := make([]byte, maxRecord)
		binary.BigEndian.PutUint16(header, uint16(bad[0]))
		binary.BigEndian.PutUint16(header[2:], uint16(bad[1]))
		if _, err := readRecord(bytes.NewReader(header), make([]byte, maxRecord)); err == nil {
			t.Fatal(bad)
		}
	}
	for _, f := range []frame{{0, 1, nil}, {data, 0, []byte{1}}, {data, 1, nil}, {window, 1, []byte{0}}, {reset, 1, []byte{1}}, {finish, 1, []byte{1}}, {openTCP, 1, []byte{1}}, {openUDP, 1, make([]byte, 19)}} {
		if _, _, err := nextFrame(f.appendTo(nil)); err == nil {
			t.Fatal(f)
		}
	}
	good := frame{data, 2, []byte("payload")}.appendTo(nil)
	for i := range good {
		if _, _, err := nextFrame(good[:i]); err == nil {
			t.Fatal(i)
		}
	}
}

// Check sustained cover deterministically after the startup allowance.
// Give the smaller record the same opportunity to reach a shared range
// as its larger neighbor. Vary which member of each pair arrives first.
func TestSustainedSharedRanges(t *testing.T) {
	for _, pair := range [][2]int{{43, 75}, {111, 197}, {267, 416}, {521, 835}, {1061, 1281}, {1483, 1883}} {
		for first := range 2 {
			credit, remainder := 0, 0
			var covered [2]int
			for i := range 8192 {
				j := (i + first) % 2
				n := pair[j]
				remainder += n
				credit = min(maxBudget, credit+remainder/8)
				remainder %= 8
				lo, hi := paddingRange(n, credit, byte(i*157))
				otherLo, otherHi := paddingRange(pair[1-j], credit, byte(i*157))
				if lo == otherLo && hi == otherHi && lo >= pair[1] {
					covered[j]++
				}
				credit -= (hi+lo)/2 - n
				if credit < 0 {
					t.Fatal("exceeded budget")
				}
			}
			if covered[0] == 0 || covered[1] == 0 {
				t.Errorf("no shared range for %v first=%d: %v", pair, first, covered)
			}
		}
	}
}
