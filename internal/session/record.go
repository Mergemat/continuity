// Package session multiplexes local flows on one authenticated, full-duplex
// byte stream. Its records are private to the two TLS endpoints.
package session

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"time"
)

const (
	// A full record fits inside a single HTTP/2 DATA frame. Segmentation
	// below that layer remains the transport's decision.
	maxRecord    = 16384 - 9 // reserve the HTTP/2 frame header
	recordHeader = 4
	frameHeader  = 7
	maxData      = maxRecord - recordHeader - frameHeader
	maxDatagram  = 2048
	gather       = 500 * time.Microsecond
)
const (
	openTCP byte = iota + 1
	openUDP
	data
	finish
	reset
	window
	ping
	pong
)

var errFrame = errors.New("invalid session record")

type frame struct {
	kind    byte
	id      uint32
	payload []byte
}

func (f frame) size() int { return frameHeader + len(f.payload) }
func (f frame) appendTo(p []byte) []byte {
	p = append(p, f.kind)
	p = binary.BigEndian.AppendUint32(p, f.id)
	p = binary.BigEndian.AppendUint16(p, uint16(len(f.payload)))
	return append(p, f.payload...)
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
	if n == maxRecord {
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
	start := recordHeader + frameHeader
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
	hi := min(maxRecord, n+credit, lo+3*step)
	lo = min(lo, hi)
	if lo == hi && hi > n {
		lo--
	}
	return lo, hi
}

// Plaintext padding is zeroed before passing to TLS. Never copy unused
// bytes of another flow into a record, even though both share a peer.
func (p *padding) seal(b []byte) []byte {
	used := len(b)
	n := p.size(used)
	b = b[:n]
	clear(b[used:])
	binary.BigEndian.PutUint16(b[:2], uint16(n))
	binary.BigEndian.PutUint16(b[2:4], uint16(used))
	return b
}

func readRecord(r io.Reader, b []byte) ([]byte, error) {
	if _, err := io.ReadFull(r, b[:recordHeader]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(b))
	used := int(binary.BigEndian.Uint16(b[2:]))
	if n > maxRecord || used > n || used < recordHeader+frameHeader {
		return nil, errFrame
	}
	if _, err := io.ReadFull(r, b[recordHeader:n]); err != nil {
		return nil, err
	}
	return b[recordHeader:used], nil
}

func nextFrame(b []byte) (frame, []byte, error) {
	if len(b) < frameHeader {
		return frame{}, nil, errFrame
	}
	f := frame{kind: b[0], id: binary.BigEndian.Uint32(b[1:])}
	end := frameHeader + int(binary.BigEndian.Uint16(b[5:]))
	if (f.id == 0) != (f.kind == ping || f.kind == pong) || end > len(b) {
		return frame{}, nil, errFrame
	}
	f.payload = b[frameHeader:end]
	switch f.kind {
	case openTCP, openUDP:
		if len(f.payload) != 6 && len(f.payload) != 18 {
			return frame{}, nil, errFrame
		}
	case data:
		if len(f.payload) == 0 {
			return frame{}, nil, errFrame
		}
	case finish, reset, ping, pong:
		if len(f.payload) != 0 {
			return frame{}, nil, errFrame
		}
	case window:
		if len(f.payload) != 4 {
			return frame{}, nil, errFrame
		}
	default:
		return frame{}, nil, errFrame
	}
	return f, b[end:], nil
}
