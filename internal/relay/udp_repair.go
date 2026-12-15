package relay

import (
	"crypto/subtle"
	"encoding/binary"
	"sync"
	"time"

	"continuity.local/continuity/internal/ports"
)

// This extension is limited to replies on one negotiated CONNECT
// attachment. A replacement attachment starts its own sequence space.
const (
	repairHeader  = "Continuity-UDP-Repair"
	repairVersion = "xor6-1"
	repairCount   = 6
	repairFirst   = 3
	repairParity  = repairFirst + repairCount
	maxRepair     = maxPacket + 7
	repairWindow  = 500 * time.Millisecond
)

// Serialize only protected replies. A gateway attachment can have more
// than one peer socket. Ordinary data is sent without waiting for a group.
type repairEncoder struct {
	mu                    sync.Mutex
	group                 uint32
	index, total, largest int
	start                 time.Time
	frame                 [maxRepair]byte
	parity                [maxRepair]byte
}

func (e *repairEncoder) next() {
	e.group++
	clear(e.parity[5 : 7+e.largest])
	e.index, e.total, e.largest = 0, 0, 0
}

func (e *repairEncoder) send(s *packetSender, p []byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	if e.index > 0 && now.Sub(e.start) > repairWindow {
		e.next()
	}
	if e.index == 0 {
		e.start = now
	}
	e.frame[0] = repairFirst + byte(e.index)
	binary.BigEndian.PutUint32(e.frame[1:], e.group)
	copy(e.frame[5:], p)
	if err := s.raw(e.frame[:5+len(p)]); err != nil {
		e.next()
		return err
	}
	e.index++
	e.total += len(p)
	e.largest = max(e.largest, len(p))
	e.parity[5] ^= byte(len(p) >> 8)
	e.parity[6] ^= byte(len(p))
	subtle.XORBytes(e.parity[7:], e.parity[7:], p)
	if e.index == repairCount {
		// Skip sparse and highly uneven groups. Count the parity header
		// against the one-third budget before transport fragmentation.
		if (7+e.largest)*3 <= e.total && time.Since(e.start) <= repairWindow {
			e.parity[0] = repairParity
			binary.BigEndian.PutUint32(e.parity[1:], e.group)
			// All six originals have already been submitted. Losing the
			// optional parity must not tear down their association.
			_ = s.raw(e.parity[:7+e.largest])
		}
		e.next()
	}
	return nil
}

type repairGroup struct {
	id             uint32
	seen           byte
	length         uint16
	width, largest int
	start          time.Time
	xor            [maxPacket]byte
}

type repairDecoder struct {
	extra                         ports.Set
	groups                        [16]repairGroup
	latest                        uint32
	initialized                   bool
	parity, recovered, extraBytes uint64
}

// Frames 3..8 carry originals, frame 9 carries their XOR and the XOR of
// their lengths. Return each original immediately and at most one repair.
// Callers must validate both outputs through the normal destination policy.
func (d *repairDecoder) accept(b []byte, now time.Time) (original, repair []byte) {
	if len(b) < 5 || b[0] < repairFirst || b[0] > repairParity {
		return
	}
	isParity := b[0] == repairParity
	p := b[5:]
	if isParity {
		if len(p) < 2+11 || len(p) > maxPacket+2 {
			return
		}
		p = p[2:]
		// The reserved bytes in every original are zero. Six valid
		// address types (1 or 4) XOR to either zero or five.
		if p[0]|p[1]|p[2] != 0 || p[3] != 0 && p[3] != 5 {
			return
		}
	} else if _, _, ok := parseGrantedUDP(p, d.extra); !ok {
		return
	}
	id := binary.BigEndian.Uint32(b[1:])
	// Serial number arithmetic handles wraparound. Never recreate an
	// evicted group for a delayed original that was already recovered.
	if !d.initialized || int32(id-d.latest) > 0 {
		d.latest = id
		d.initialized = true
	}
	if d.latest-id >= uint32(len(d.groups)) {
		return
	}
	g := &d.groups[id%uint32(len(d.groups))]
	if g.seen == 0 || g.id != id {
		*g = repairGroup{id: id, start: now}
	}
	bit := byte(1) << (b[0] - repairFirst)
	if g.seen&bit != 0 {
		return
	}
	g.seen |= bit
	if isParity {
		d.parity++
		d.extraBytes += uint64(len(b))
		g.length ^= binary.BigEndian.Uint16(b[5:])
		g.width = len(p)
	} else {
		d.extraBytes += 5
		original = p
		g.largest = max(g.largest, len(p))
		g.length ^= uint16(len(p))
	}
	const dataMask = 1<<repairCount - 1
	missing := dataMask &^ g.seen
	if missing == 0 || now.Sub(g.start) > time.Second {
		return
	}
	subtle.XORBytes(g.xor[:], g.xor[:], p)
	if g.width == 0 || missing&(missing-1) != 0 || g.width != max(g.largest, int(g.length)) {
		return
	}
	// A bad repair must never suppress a valid original that arrives later.
	for _, v := range g.xor[g.length:g.width] {
		if v != 0 {
			return
		}
	}
	if _, _, ok := parseGrantedUDP(g.xor[:g.length], d.extra); !ok {
		return
	}
	g.seen |= missing
	repair = g.xor[:g.length]
	return
}
