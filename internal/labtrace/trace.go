// Package labtrace matches synthetic UDP probes with a packet-lab echo
// receipt. Only the disposable lab and the opt-in route tests use it.
package labtrace

import (
	"encoding/binary"
	"errors"
	"time"
)

const Count = 45
const All uint64 = (1 << Count) - 1
const Query uint64 = 0xffff_ffff_ffff_fffe
const magic = "CLUDP01"
const timedMagic = "CLUDP02"
const TimedSize = 960

type ID [24]byte

func Tag(p []byte, id ID, index int) {
	p[0] = byte(index)
	copy(p[1:], magic)
	copy(p[8:32], id[:])
}

// TagTimed reserves two empty samples after the batch sequence at [32:34].
// An ordinary echo of this request must not look like a timed reply.
func TagTimed(p []byte, id ID, index int) {
	if len(p) != TimedSize || index < 0 || index >= Count {
		return
	}
	Tag(p, id, index)
	copy(p[1:8], timedMagic)
	clear(p[34:50])
}

func timed(p []byte) bool {
	return len(p) == TimedSize && p[0] < Count && string(p[1:8]) == timedMagic
}

// StampTimed records elapsed nanoseconds on the echo service's monotonic clock.
func StampTimed(p []byte, received, sent time.Duration) bool {
	if !timed(p) || received <= 0 || sent < received {
		return false
	}
	binary.BigEndian.PutUint64(p[34:42], uint64(received))
	binary.BigEndian.PutUint64(p[42:50], uint64(sent))
	return true
}

func Times(p []byte) (received, sent time.Duration, ok bool) {
	if !timed(p) {
		return 0, 0, false
	}
	received = time.Duration(binary.BigEndian.Uint64(p[34:42]))
	sent = time.Duration(binary.BigEndian.Uint64(p[42:50]))
	if received <= 0 || sent < received {
		return 0, 0, false
	}
	return received, sent, true
}

func Parse(p []byte) (ID, uint64, bool) {
	if len(p) < 32 || p[0] >= Count || (string(p[1:8]) != magic && !timed(p)) {
		return ID{}, 0, false
	}
	return ID(p[8:32]), uint64(1) << p[0], true
}

// Reply contains the 32-byte challenge and three sets of probe indices.
type Reply [56]byte

type Receipt struct {
	Seen, Echoed, Duplicates uint64
}

func (r Receipt) Encode(challenge [32]byte) (b Reply) {
	copy(b[:], challenge[:])
	binary.BigEndian.PutUint64(b[32:], r.Seen)
	binary.BigEndian.PutUint64(b[40:], r.Echoed)
	binary.BigEndian.PutUint64(b[48:], r.Duplicates)
	return b
}

func (b Reply) Decode(challenge [32]byte, received uint64) (Receipt, error) {
	r := Receipt{binary.BigEndian.Uint64(b[32:]), binary.BigEndian.Uint64(b[40:]), binary.BigEndian.Uint64(b[48:])}
	if [32]byte(b[:32]) != challenge || r.Seen&^All != 0 || (r.Echoed|r.Duplicates)&^r.Seen != 0 || received&^r.Echoed != 0 {
		return Receipt{}, errors.New("inconsistent UDP receipt")
	}
	return r, nil
}

// Batch uses the same 45-bit receipts in a fixed 720-probe sequence.
// The extra 8 challenge bytes bind the TCP reply to the request.
const (
	BatchGroups = 16
	BatchCount  = BatchGroups * Count
	BatchQuery  = Query - 1
)

func Group(challenge [32]byte, group int) [32]byte {
	challenge[23] ^= byte(group)
	return challenge
}
