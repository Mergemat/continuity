package relay

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// muxFrame is a reliable control or data frame stored for retransmission if its
// carrier packet is lost. Unreliable datagrams and ACKs are not stored here.
type muxFrame struct {
	kind     byte
	streamID uint32
	offset   uint64
	data     []byte
	dst      netip.AddrPort
	udp      bool
	fin      bool
	limit    uint64
	errCode  uint64
}

// sentPacket tracks one in-flight UDP packet for ACK, RTT, BBR delivery-rate,
// and RFC 9002 RACK loss detection.
type sentPacket struct {
	pktNum              uint64
	sentAt              time.Time
	size                int
	wireSize            int // size * (K+P)/K when FEC-protected, else size (for physical wire-capacity BBR)
	ackEliciting        bool
	fecWait             uint64 // minimum pktNum gap before packet-threshold loss (lets FEC parity arrive first)
	deliveredAtSend     uint64
	deliveredTimeAtSend time.Time
	firstSentAtSend     time.Time
	isAppLimited        bool
	frames              []muxFrame
}

// ackRange represents an inclusive packet-number interval [lo, hi].
type ackRange struct {
	lo, hi uint64
}

// ackTracker maintains received packet numbers as coalesced intervals in
// descending order (ranges[0].hi is always the largest received pktNum).
type ackTracker struct {
	ranges       []ackRange
	largestAt    time.Time
	ackEliciting int
	immediate    bool
	hasPackets   bool
	fecRecovered uint64
}

func (a *ackTracker) onReceive(pktNum uint64, now time.Time, ackEliciting bool) {
	if !a.hasPackets {
		a.hasPackets = true
		a.ranges = append(a.ranges[:0], ackRange{pktNum, pktNum})
		a.largestAt = now
		if ackEliciting {
			a.ackEliciting++
		}
		return
	}

	// Fast path: strictly next in-order packet (95%+ of packets).
	if pktNum == a.ranges[0].hi+1 {
		a.ranges[0].hi = pktNum
		a.largestAt = now
		if ackEliciting {
			a.ackEliciting++
		}
		return
	}

	// Higher than largest with a gap -> out-of-order / loss detected!
	if pktNum > a.ranges[0].hi+1 {
		a.ranges = append(a.ranges, ackRange{})
		copy(a.ranges[1:], a.ranges[:len(a.ranges)-1])
		a.ranges[0] = ackRange{pktNum, pktNum}
		if len(a.ranges) > muxMaxAckRanges {
			a.ranges = a.ranges[:muxMaxAckRanges]
		}
		a.largestAt = now
		if ackEliciting {
			a.ackEliciting++
			a.immediate = true
		}
		return
	}

	// Out-of-order older packet: insert and coalesce into descending ranges.
	if ackEliciting {
		a.ackEliciting++
		a.immediate = true
	}
	for i := range a.ranges {
		r := &a.ranges[i]
		if pktNum >= r.lo && pktNum <= r.hi {
			return // already recorded
		}
		if pktNum == r.hi+1 {
			r.hi = pktNum
			if i > 0 && a.ranges[i-1].lo == r.hi+1 {
				a.ranges[i-1].lo = r.lo
				a.ranges = append(a.ranges[:i], a.ranges[i+1:]...)
			}
			return
		}
		if pktNum+1 == r.lo {
			r.lo = pktNum
			if i+1 < len(a.ranges) && a.ranges[i+1].hi+1 == r.lo {
				r.lo = a.ranges[i+1].lo
				a.ranges = append(a.ranges[:i+1], a.ranges[i+2:]...)
			}
			return
		}
		if pktNum > r.hi {
			// Insert before index i.
			a.ranges = append(a.ranges, ackRange{})
			copy(a.ranges[i+1:], a.ranges[i:len(a.ranges)-1])
			a.ranges[i] = ackRange{pktNum, pktNum}
			if len(a.ranges) > muxMaxAckRanges {
				a.ranges = a.ranges[:muxMaxAckRanges]
			}
			return
		}
	}
	if len(a.ranges) < muxMaxAckRanges {
		a.ranges = append(a.ranges, ackRange{pktNum, pktNum})
	}
}

// appendFrame writes a FRAME_ACK into dst using RFC 9000 gap/range encoding.
func (a *ackTracker) appendFrame(dst []byte, now time.Time, maxBytes int) []byte {
	if !a.hasPackets || len(a.ranges) == 0 {
		return dst
	}
	start := len(dst)
	largest := a.ranges[0].hi
	firstRange := a.ranges[0].hi - a.ranges[0].lo
	delayUs := uint64(0)
	if d := now.Sub(a.largestAt); d > 0 {
		delayUs = uint64(d / time.Microsecond)
	}
	// Determine how many extra ranges fit in maxBytes.
	var tmp [binary.MaxVarintLen64]byte
	fecLen := binary.PutUvarint(tmp[:], a.fecRecovered)
	baseLen := 1 + binary.PutUvarint(tmp[:], largest) +
		binary.PutUvarint(tmp[:], delayUs) +
		binary.PutUvarint(tmp[:], firstRange) + 1 + fecLen
	if baseLen > maxBytes {
		return dst
	}
	used := baseLen
	extra := 0
	for i := 1; i < len(a.ranges) && extra < muxMaxAckRanges-1; i++ {
		gap := a.ranges[i-1].lo - a.ranges[i].hi - 2
		rlen := a.ranges[i].hi - a.ranges[i].lo
		need := binary.PutUvarint(tmp[:], gap) + binary.PutUvarint(tmp[:], rlen)
		if used+need > maxBytes {
			break
		}
		used += need
		extra++
	}
	dst = append(dst, frameAck)
	dst = binary.AppendUvarint(dst, largest)
	dst = binary.AppendUvarint(dst, delayUs)
	dst = binary.AppendUvarint(dst, firstRange)
	dst = binary.AppendUvarint(dst, uint64(extra))
	for i := 1; i <= extra; i++ {
		gap := a.ranges[i-1].lo - a.ranges[i].hi - 2
		rlen := a.ranges[i].hi - a.ranges[i].lo
		dst = binary.AppendUvarint(dst, gap)
		dst = binary.AppendUvarint(dst, rlen)
	}
	dst = binary.AppendUvarint(dst, a.fecRecovered)
	_ = start
	a.ackEliciting = 0
	a.immediate = false
	return dst
}

type parsedAck struct {
	largest      uint64
	delay        time.Duration
	ranges       []ackRange // descending inclusive ranges
	fecRecovered uint64
}

func parseAckFrame(b []byte, scratch []ackRange) (parsedAck, []byte, error) {
	largest, b, err := readUvarint(b)
	if err != nil {
		return parsedAck{}, nil, err
	}
	delayUs, b, err := readUvarint(b)
	if err != nil {
		return parsedAck{}, nil, err
	}
	firstRange, b, err := readUvarint(b)
	if err != nil || firstRange > largest {
		return parsedAck{}, nil, errMuxFrame
	}
	extra, b, err := readUvarint(b)
	if err != nil || extra > muxMaxAckRanges {
		return parsedAck{}, nil, errMuxFrame
	}
	ranges := append(scratch[:0], ackRange{lo: largest - firstRange, hi: largest})
	smallest := largest - firstRange
	for range extra {
		var gap, rlen uint64
		gap, b, err = readUvarint(b)
		if err != nil {
			return parsedAck{}, nil, err
		}
		rlen, b, err = readUvarint(b)
		if err != nil {
			return parsedAck{}, nil, err
		}
		if smallest < gap+2 {
			return parsedAck{}, nil, errMuxFrame
		}
		hi := smallest - gap - 2
		if rlen > hi {
			return parsedAck{}, nil, errMuxFrame
		}
		lo := hi - rlen
		ranges = append(ranges, ackRange{lo: lo, hi: hi})
		smallest = lo
	}
	fecRec, b, err := readUvarint(b)
	if err != nil {
		return parsedAck{}, nil, err
	}
	return parsedAck{
		largest:      largest,
		delay:        time.Duration(delayUs) * time.Microsecond,
		ranges:       ranges,
		fecRecovered: fecRec,
	}, b, nil
}

// packetTracker maintains in-flight packets in ascending pktNum order and
// implements RFC 9002 RACK + adaptive reordering-aware loss detection.
type packetTracker struct {
	sent             []*sentPacket // ascending pktNum
	largestAcked     uint64
	lossTime         time.Time
	lastPTO          time.Time
	ptoCount         int
	pktThreshold     uint64 // starts at 3, adapts upward on detected reordering and decays back
	cleanAcked       uint64 // clean ACKed packets since last spurious loss
	peerFecRecovered uint64 // cumulative peer FEC recoveries (keeps cc.lossRate calibrated to raw link loss)
	recentLost       [256]uint64
	recentLostIdx    int
	totalSent        uint64
	totalAcked       uint64
	totalLost        uint64
	spuriousLosses   uint64
	totalPTOs        uint64
}

func (t *packetTracker) recordLost(pktNum uint64) {
	t.recentLost[t.recentLostIdx] = pktNum
	t.recentLostIdx = (t.recentLostIdx + 1) % len(t.recentLost)
}

// consumeRecentLost removes any previously-declared-lost packet numbers now
// acknowledged by ack. When adaptThreshold is true (genuine reordering, not
// FEC recovery), it raises pktThreshold so future reordering avoids false loss.
func (t *packetTracker) consumeRecentLost(ack parsedAck, adaptThreshold bool) int {
	matched := 0
	for i := range t.recentLost {
		pn := t.recentLost[i]
		if pn == 0 || pn > ack.largest {
			continue
		}
		for _, r := range ack.ranges {
			if pn >= r.lo && pn <= r.hi {
				t.recentLost[i] = 0
				matched++
				if adaptThreshold {
					t.spuriousLosses++
					delta := ack.largest - pn
					if delta+2 > t.pktThreshold {
						t.pktThreshold = min(32, delta+2)
					}
					t.cleanAcked = 0
				}
				break
			}
			if pn > r.hi {
				break
			}
		}
	}
	return matched
}

func (t *packetTracker) checkSpurious(ack parsedAck) bool {
	return t.consumeRecentLost(ack, true) > 0
}

func (t *packetTracker) onSent(p *sentPacket) {
	t.sent = append(t.sent, p)
	if p.ackEliciting {
		t.totalSent++
	}
}

func (t *packetTracker) hasAckEliciting() bool {
	for _, p := range t.sent {
		if p.ackEliciting {
			return true
		}
	}
	return false
}

func (t *packetTracker) lastAckElicitingTime() time.Time {
	for i := len(t.sent) - 1; i >= 0; i-- {
		if t.sent[i].ackEliciting {
			return t.sent[i].sentAt
		}
	}
	return time.Time{}
}

// onAck processes a parsed ACK frame, returning lost packets to retransmit
// and updating the congestion controller.
func (t *packetTracker) onAck(now time.Time, ack parsedAck, cc *muxCC) (lost []*sentPacket) {
	if ack.largest > t.largestAcked {
		t.largestAcked = ack.largest
	}
	if t.pktThreshold < 3 {
		t.pktThreshold = 3
	}
	var newFecRec int
	if ack.fecRecovered > t.peerFecRecovered {
		delta := ack.fecRecovered - t.peerFecRecovered
		if delta > 64 {
			delta = 64
		}
		newFecRec = int(delta)
		t.peerFecRecovered = ack.fecRecovered
	}
	alreadyLost := t.consumeRecentLost(ack, newFecRec == 0)
	spurious := newFecRec == 0 && alreadyLost > 0
	netFecLoss := max(0, newFecRec-alreadyLost)
	if len(t.sent) == 0 {
		if netFecLoss > 0 {
			for range netFecLoss {
				cc.recordOutcome(true)
			}
		}
		cc.syncInFlight(0)
		return nil
	}

	var rttSample time.Duration
	var bestSample *sentPacket
	var ackedBytes, deliveredWireBytes, ackedCount int
	var lostBytes, lostCount int

	// Match sent packets against descending ACK ranges in O(len(sent) + len(ranges)).
	// Since t.sent is ascending and ack.ranges is descending, walk ranges from back (smallest).
	ri := len(ack.ranges) - 1
	kept := t.sent[:0]
	newlyAckedAny := false

	// RACK loss thresholds (RFC 9002) with adaptive reordering threshold.
	pktThreshold := t.pktThreshold
	maxRTT := max(cc.srtt, cc.latestRTT)
	lossDelay := max(maxRTT*9/8, 10*time.Millisecond)
	if !cc.hasRTT {
		lossDelay = 200 * time.Millisecond
	}
	lostSendTime := now.Add(-lossDelay)
	t.lossTime = time.Time{}

	inFlight := 0
	for _, p := range t.sent {
		// Advance range cursor past ranges completely below p.pktNum.
		for ri >= 0 && ack.ranges[ri].hi < p.pktNum {
			ri--
		}
		if ri >= 0 && p.pktNum >= ack.ranges[ri].lo && p.pktNum <= ack.ranges[ri].hi {
			// Packet is newly ACKed!
			newlyAckedAny = true
			if p.ackEliciting {
				ackedBytes += p.size
				ws := p.wireSize
				if ws <= 0 {
					ws = p.size
				}
				deliveredWireBytes += ws
				ackedCount++
				t.totalAcked++
				if bestSample == nil || p.sentAt.After(bestSample.sentAt) || (p.sentAt.Equal(bestSample.sentAt) && p.pktNum > bestSample.pktNum) {
					bestSample = p
				}
			}
			if p.pktNum == ack.largest {
				if d := now.Sub(p.sentAt); d > 0 {
					rttSample = d
				}
			}
			continue
		}

		// Not ACKed: check RACK + adaptive packet-threshold loss if below largestAcked.
		// For FEC-protected shards, wait until the block's parity packets have had
		// a chance to arrive (fecWait) before declaring packet-threshold loss, so
		// we never waste bandwidth retransmitting packets recovered in 0 RTT by FEC.
		if p.pktNum < t.largestAcked {
			thresh := max(pktThreshold, p.fecWait)
			if t.largestAcked-p.pktNum >= thresh || !p.sentAt.After(lostSendTime) {
				if p.ackEliciting {
					lostBytes += p.size
					lostCount++
					t.totalLost++
					t.recordLost(p.pktNum)
					lost = append(lost, p)
				}
				continue
			}
			// Not yet lost, schedule RACK loss timer.
			when := p.sentAt.Add(lossDelay)
			if t.lossTime.IsZero() || when.Before(t.lossTime) {
				t.lossTime = when
			}
		}
		if p.ackEliciting {
			inFlight += p.size
		}
		kept = append(kept, p)
	}
	// Clear trailing references so GC can collect freed packets.
	clear(t.sent[len(kept):])
	t.sent = kept

	if newlyAckedAny {
		t.ptoCount = 0
		t.lastPTO = time.Time{}
		if !spurious && ackedCount > 0 && t.pktThreshold > 3 {
			t.cleanAcked += uint64(ackedCount)
			if t.cleanAcked >= 128 {
				step := max(uint64(1), (t.pktThreshold-3)/2)
				t.pktThreshold = max(uint64(3), t.pktThreshold-step)
				t.cleanAcked = 0
			}
		}
	}
	// If ack.largest was a non-tracked FEC parity packet, derive RTT from
	// bestSample when it was sent immediately before parity (<= 4 packets).
	if rttSample == 0 && bestSample != nil && ack.largest >= bestSample.pktNum && ack.largest-bestSample.pktNum <= 4 {
		if d := now.Sub(bestSample.sentAt); d > 0 {
			rttSample = d
		}
	}
	if newlyAckedAny || lostCount > 0 || netFecLoss > 0 {
		// Attribute FEC-recovered packets as raw physical losses for FEC
		// calibration without triggering retransmission or congestion collapse.
		rawAcked := max(0, ackedCount-netFecLoss)
		rawLost := lostCount + netFecLoss
		cc.onAckBatch(now, ackedBytes, deliveredWireBytes, rawAcked, lostBytes, rawLost, lostCount, bestSample, rttSample, ack.delay)
	}
	cc.syncInFlight(inFlight)
	return lost
}

// detectTimedOutLosses fires when t.lossTime expires (RACK time-based loss).
func (t *packetTracker) detectTimedOutLosses(now time.Time, cc *muxCC) (lost []*sentPacket) {
	if len(t.sent) == 0 || t.lossTime.IsZero() || now.Before(t.lossTime) {
		return nil
	}
	maxRTT := max(cc.srtt, cc.latestRTT)
	lossDelay := max(maxRTT*9/8, 10*time.Millisecond)
	if !cc.hasRTT {
		lossDelay = 200 * time.Millisecond
	}
	lostSendTime := now.Add(-lossDelay)
	t.lossTime = time.Time{}

	var lostBytes, lostCount int
	inFlight := 0
	kept := t.sent[:0]
	for _, p := range t.sent {
		if p.pktNum < t.largestAcked {
			if !p.sentAt.After(lostSendTime) {
				if p.ackEliciting {
					lostBytes += p.size
					lostCount++
					t.totalLost++
					t.recordLost(p.pktNum)
					lost = append(lost, p)
				}
				continue
			}
			when := p.sentAt.Add(lossDelay)
			if t.lossTime.IsZero() || when.Before(t.lossTime) {
				t.lossTime = when
			}
		}
		if p.ackEliciting {
			inFlight += p.size
		}
		kept = append(kept, p)
	}
	clear(t.sent[len(kept):])
	t.sent = kept
	if lostCount > 0 {
		cc.onAckBatch(now, 0, 0, 0, lostBytes, lostCount, lostCount, nil, 0, 0)
	}
	cc.syncInFlight(inFlight)
	return lost
}

// oldestForPTO returns up to n oldest ack-eliciting packets with frames to probe.
func (t *packetTracker) oldestForPTO(n int) []*sentPacket {
	var out []*sentPacket
	for _, p := range t.sent {
		if p.ackEliciting && len(p.frames) > 0 {
			out = append(out, p)
			if len(out) >= n {
				break
			}
		}
	}
	return out
}
