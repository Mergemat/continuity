package flowwire

import "testing"

func TestPaddingBudget(t *testing.T) {
	for _, n := range []int{5, 6, 7, 8, 11, 15, 17, 29, 43, 75, 96, 111, 240, 480, 960, 1200, 1472, 4096, MaxWire - 1, MaxWire} {
		p := padding{credit: initialPadding}
		extra := 0
		for i := 1; i <= 4096; i++ {
			got := p.size(n)
			extra += got - n
			if got < n || got > MaxWire || p.credit < 0 || p.credit > maxBudget || extra > initialPadding+i*n/8 {
				t.Fatalf("size=%d record=%d output=%d extra=%d credit=%d", n, i, got, extra, p.credit)
			}
		}
	}
}

func TestCoverSurvivesSustainedTraffic(t *testing.T) {
	for n := Header + 1; n < MaxWire; n++ {
		// No accumulated credit. Every earlier record spent its full allowance.
		lo, hi := paddingRange(n, n/8, 0)
		// With a four-byte header, the smallest records earn only a
		// fraction of a byte. They carry it forward to the next record.
		if n < 8 {
			if lo != n || hi != n {
				t.Fatalf("spent fractional credit on %d", n)
			}
			lo, hi = paddingRange(n, 2*n/8, 0)
		}
		if lo < n || hi > MaxWire || lo >= hi || hi-n > max(1, n/8) {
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

func TestControlAndDataShareBudget(t *testing.T) {
	c := NewCover()
	spent := 0
	for range 1000 {
		n := c.ControlBytes()
		if n == 0 {
			break
		}
		if n < 12 || n > 192 {
			t.Fatal("invalid control field size", n)
		}
		spent += n + 16
	}
	if c.ControlBytes() != 0 || spent > initialPadding || spent+c.budget.credit != initialPadding {
		t.Fatal("idle control traffic minted credit")
	}
	for i := 1; i <= 5000; i++ {
		const used = 137
		spent += c.Size(used) - used
		if n := c.ControlBytes(); n != 0 {
			spent += n + 16
		}
		if spent > initialPadding+i*used/8 {
			t.Fatalf("control and payload overspent on record %d", i)
		}
	}
}
