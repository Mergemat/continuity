package flowwire

import (
	"crypto/rand"
	"encoding/binary"
	"math/bits"
	"sync"
)

// Cover shares one directional allowance across independent streams.
// A burst of short flows must not mint a fresh allowance per destination.
type Cover struct {
	mu     sync.Mutex
	budget padding
}

func NewCover() *Cover { return &Cover{budget: padding{credit: initialPadding}} }

// Size returns the padded record size for an already bounded payload.
func (c *Cover) Size(used int) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.budget.size(used)
}

// The budget is per direction and per connection, never per destination.
// The first few small writes have some cover even before any bulk data.
// There is no time-based refill, periodic write or standalone filler.
const (
	initialPadding = 2048
	maxBudget      = 8192
)

type padding struct {
	credit    int
	remainder int
}

func (p *padding) size(n int) int {
	p.remainder += n
	p.credit = min(maxBudget, p.credit+p.remainder/8)
	p.remainder %= 8
	// Spend accumulated credit on broad, overlapping length ranges.
	// Keep some for later records. Even after a long run of tiny writes
	// each new record earns a smaller range instead of running out and
	// sending the exact original length indefinitely.
	if n == MaxWire {
		return n
	}
	var r [3]byte
	rand.Read(r[:])
	low, high := paddingRange(n, p.credit, r[2])
	// Scale a random 16-bit value into the inclusive interval.
	padded := low + int((uint32(binary.BigEndian.Uint16(r[:]))*uint32(high-low+1))>>16)
	p.credit -= padded - n
	return padded
}

func paddingRange(n, credit int, choice byte) (int, int) {
	// During a burst use the same range for the entire class. When
	// credit runs low, only occasionally buy a wide range. Wait until
	// even the smallest member can afford it. Otherwise the large writes
	// could consume all the cover before a small one gets a chance.
	start := Header + 1
	for _, b := range [...]struct{ end, width int }{{96, 48}, {224, 80}, {480, 96}, {912, 160}, {1312, 96}, {1984, 128}} {
		if n <= b.end {
			cost := b.end + b.width - start
			if credit >= cost && (credit >= cost+384 || choice < 64) {
				return b.end, b.end + b.width
			}
			break
		}
		start = b.end + 1
	}
	// Keep earning credit on smaller writes, including when the previous
	// record spent the entire balance. Nearby ranges still overlap.
	shift := 5
	if n <= 1984 {
		shift = 6
	}
	step := 1 << max(1, bits.Len(uint(n))-shift)
	lo := (n + step - 1) &^ (step - 1)
	hi := min(MaxWire, n+credit, lo+3*step)
	lo = min(lo, hi)
	if lo == hi && hi > n {
		lo--
	}
	return lo, hi
}

// ControlBytes reserves part of the same allowance used for data records.
// HTTP/2 header blocks can be emitted as separate TLS records, even when
// the first data record is padded. Reserve space for the field name and
// HPACK length prefix too. Control messages never replenish the allowance.
func (c *Cover) ControlBytes() int {
	const maxField = 192
	const overhead = 16
	const minimum = 12
	c.mu.Lock()
	defer c.mu.Unlock()
	limit := min(maxField, c.budget.credit-overhead)
	if limit < minimum {
		return 0
	}
	var b [1]byte
	rand.Read(b[:])
	n := minimum + int(b[0])*(limit-minimum+1)/256
	c.budget.credit -= n + overhead
	return n
}
