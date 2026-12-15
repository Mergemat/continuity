package relay

import (
	"crypto/subtle"
	"encoding/binary"
	"sync"
	"time"

	"github.com/Mergemat/continuity/internal/link"
	"github.com/Mergemat/continuity/internal/ports"
)

// This extension is limited to replies on one negotiated CONNECT
// attachment. A replacement attachment starts its own sequence space.
const (
	repairHeader  = link.UDPRepairHeader
	retryVersion  = link.UDPRepairRetry
	repairVersion = "xor6-1"
	repairCount   = 6
	repairFirst   = 3
	repairParity  = repairFirst + repairCount
	maxRepair     = maxPacket + 7
	repairWindow  = 500 * time.Millisecond
)

type repairLane struct {
	total, largest int
	parity         [maxRepair]byte
}

// Serialize only protected replies. A gateway attachment can have more
// than one peer socket. Ordinary data is sent without waiting for a group.
type repairEncoder struct {
	mu           sync.Mutex
	group        uint32
	count, depth int
	start        time.Time
	frame        [maxRepair]byte
	lanes        [3]repairLane
}

// End the entire batch, including partially sent groups. Never reuse their
// sequence numbers even if SendDatagram fails halfway through a split.
func (e *repairEncoder) reset(depth int) {
	for i := range e.depth {
		g := &e.lanes[i]
		clear(g.parity[5 : 7+g.largest])
		g.total, g.largest = 0, 0
	}
	e.group += uint32(e.depth)
	e.count, e.depth = 0, depth
}

func (e *repairEncoder) send(s *packetSender, p []byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	if e.depth == 0 || now.Sub(e.start) > repairWindow {
		if e.count != 0 {
			e.reset(1)
		} else {
			e.depth = 1
		}
	}
	if e.count == 0 {
		e.start = now
	}
	// The first six packets and slow flows use consecutive groups. On a
	// fast flow distribute successive losses over three independent XORs
	// using the existing group and slot numbers. No decoder change needed.
	lane := e.count % e.depth
	index := e.count / e.depth
	id := e.group + uint32(lane)
	g := &e.lanes[lane]
	e.frame[0] = repairFirst + byte(index)
	binary.BigEndian.PutUint32(e.frame[1:], id)
	copy(e.frame[5:], p)
	if err := s.raw(e.frame[:5+len(p)]); err != nil {
		e.reset(1)
		return err
	}
	e.count++
	g.total += len(p)
	g.largest = max(g.largest, len(p))
	g.parity[5] ^= byte(len(p) >> 8)
	g.parity[6] ^= byte(len(p))
	subtle.XORBytes(g.parity[7:], g.parity[7:], p)
	if index == repairCount-1 {
		// The parity header counts against the one-third budget before
		// fragmentation. A lost parity is never fatal to the originals.
		if (7+g.largest)*3 <= g.total && time.Since(e.start) <= repairWindow {
			g.parity[0] = repairParity
			binary.BigEndian.PutUint32(g.parity[1:], id)
			_ = s.raw(g.parity[:7+g.largest])
		}
		if e.count == repairCount*e.depth {
			// At a steady rate of one reply every 12 ms the oldest lost
			// original waits at most 180 ms for its parity. Slow or idle
			// flows return to one group, with the same 500 ms hard limit.
			next := 1
			if time.Since(e.start) <= time.Duration(e.count-1)*12*time.Millisecond {
				next = len(e.lanes)
			}
			e.reset(next)
		}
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
