// Package labtrace matches synthetic UDP probes with a packet-lab echo
// receipt. Only the disposable lab and the opt-in route tests use it.
package labtrace

import (
	"encoding/binary"
	"errors"
)

const Count = 45
const All uint64 = (1 << Count) - 1
const Query uint64 = 0xffff_ffff_ffff_fffe
const magic = "CLUDP01"

type ID [24]byte

func Tag(p []byte, id ID, index int) {
	p[0] = byte(index)
	copy(p[1:], magic)
	copy(p[8:32], id[:])
}

func Parse(p []byte) (ID, uint64, bool) {
	if len(p) < 32 || p[0] >= Count || string(p[1:8]) != magic {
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
