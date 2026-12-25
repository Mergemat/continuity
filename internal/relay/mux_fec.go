package relay

import (
	"encoding/binary"
	"math/bits"
)

// Adaptive GF(2^8) Cauchy Reed-Solomon FEC for Flow/3 UDP mux.
//
// When link loss is low (< 1.5%), FEC stays disabled (0% overhead).
// When random ISP loss occurs (1.5% - 30%+), the sender dynamically emits
// P parity packets per K data packets so any P lost packets (including
// consecutive burst drops) are recovered in 0 RTT at the receiver without
// head-of-line stalling TCP streams or wasting retransmit bandwidth.

const (
	fecMaxK        = 12
	fecMaxP        = 4
	fecMetaHdrLen  = 4                                             // [frameFecMeta(1), groupID(2), shardIdx(1)]
	fecParityHdr   = 6                                             // [frameFecParity(1), groupID(2), parityIdx(1), k(1), p(1)]
	fecShardPrefix = 10                                            // [pktNum(8), origLen(2)] inside each RS data shard
	fecReserve     = fecParityHdr + fecShardPrefix - fecMetaHdrLen // 12B headroom so parity fits in MTU
	fecRxSlots     = 64                                            // bounded ring of active decode groups (< 1 MiB worst case)
)

// GF(2^8) tables with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
var (
	gfExp      [512]byte
	gfLog      [256]byte
	gfMulTable [256][256]byte
	gfCauchy   [fecMaxP][fecMaxK]byte
)

func init() {
	x := 1
	for i := range 255 {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
	for a := 1; a < 256; a++ {
		la := int(gfLog[a])
		for b := 1; b < 256; b++ {
			gfMulTable[a][b] = gfExp[la+int(gfLog[b])]
		}
	}
	// Cauchy matrix M[p][k] = inv((fecMaxK + p) ^ k).
	// Every square submatrix of a Cauchy matrix over GF(2^8) is invertible.
	for p := range fecMaxP {
		for k := range fecMaxK {
			gfCauchy[p][k] = gfInv(byte((fecMaxK + p) ^ k))
		}
	}
}

func gfInv(a byte) byte {
	if a == 0 {
		return 0
	}
	return gfExp[255-int(gfLog[a])]
}

func gfMulAdd(dst, src []byte, coeff byte) {
	if coeff == 0 {
		return
	}
	if coeff == 1 {
		for i, b := range src {
			dst[i] ^= b
		}
		return
	}
	tbl := &gfMulTable[coeff]
	for i, b := range src {
		dst[i] ^= tbl[b]
	}
}

// fecSelectParams picks (K, P) from the sender's observed physical loss rate.
// Returns (0, 0) when the link is clean (< 1.5% loss) for zero overhead.
// Activates early (lossFilled >= 8) under heavy loss so cold-start downloads
// on lossy ISP links get 0-RTT protection right after the first flight.
func fecSelectParams(lossRate float64, lossFilled int) (k, p int) {
	if lossFilled < 8 || (lossFilled < 16 && lossRate < 0.05) || lossRate < 0.02 {
		return 0, 0
	}
	switch {
	case lossRate < 0.08:
		return 12, 1 // +8.3% overhead: recovers single drops in 0 RTT near Shannon min
	case lossRate < 0.16:
		return 12, 2 // +16.7% overhead: high efficiency at 10-15% ISP loss
	case lossRate < 0.25:
		return 10, 3 // +30% overhead: burst-safe at 16-25% loss
	default:
		return 8, 3 // +37.5% overhead: extreme loss survival
	}
}

type fecParityPacket struct {
	groupID   uint16
	parityIdx byte
	k, p      byte
	payload   []byte
}

// fecEncoder accumulates data shards into a block and emits Cauchy RS parity
// packets on block completion or idle flush. Owned exclusively by runTX.
type fecEncoder struct {
	groupID uint16
	targetK int
	targetP int
	count   int
	maxLen  int
	shards  [fecMaxK][]byte
	scratch [fecMaxP][]byte
	pending []fecParityPacket
}

func (e *fecEncoder) startOrContinue(lossRate float64, lossFilled int) (groupID uint16, shardIdx byte, active bool) {
	if e.count == 0 {
		k, p := fecSelectParams(lossRate, lossFilled)
		if p == 0 {
			return 0, 0, false
		}
		e.groupID++
		if e.groupID == 0 {
			e.groupID = 1
		}
		e.targetK = k
		e.targetP = p
		e.maxLen = 0
	}
	return e.groupID, byte(e.count), true
}

// addDataShard records the sent packet (after frameFecMeta) into the current
// FEC group and generates parity packets when the group reaches targetK.
func (e *fecEncoder) addDataShard(pktNum uint64, frames []byte) {
	idx := e.count
	if idx >= fecMaxK {
		return
	}
	shardLen := fecShardPrefix + len(frames)
	buf := e.shards[idx]
	if cap(buf) < shardLen {
		buf = make([]byte, shardLen)
	} else {
		buf = buf[:shardLen]
	}
	binary.BigEndian.PutUint64(buf[:8], pktNum)
	binary.BigEndian.PutUint16(buf[8:10], uint16(len(frames)))
	copy(buf[10:], frames)
	e.shards[idx] = buf
	if shardLen > e.maxLen {
		e.maxLen = shardLen
	}
	e.count++
	if e.count >= e.targetK {
		e.emitParity(e.targetP)
	}
}

// flushTail emits parity for a partial group (>= 1 packet) when TX goes idle
// so stream tails and final FIN packets also get 0-RTT loss recovery without
// waiting a full RACK/PTO timeout on lossy links.
func (e *fecEncoder) flushTail() {
	if e.count < 1 {
		e.count = 0
		e.maxLen = 0
		return
	}
	p := min(e.targetP, max(1, (e.count*e.targetP+e.targetK-1)/e.targetK))
	e.emitParity(p)
}

func (e *fecEncoder) emitParity(pCount int) {
	k := e.count
	n := e.maxLen
	if k < 1 || pCount < 1 || n < fecShardPrefix {
		e.count = 0
		e.maxLen = 0
		return
	}
	for p := range pCount {
		out := e.scratch[p]
		if cap(out) < n {
			out = make([]byte, n)
		} else {
			out = out[:n]
			clear(out)
		}
		for i := range k {
			coeff := gfCauchy[p][i]
			gfMulAdd(out[:len(e.shards[i])], e.shards[i], coeff)
		}
		e.scratch[p] = out
		// Copy into a queued packet slice sized exactly to n.
		cp := make([]byte, n)
		copy(cp, out)
		e.pending = append(e.pending, fecParityPacket{
			groupID:   e.groupID,
			parityIdx: byte(p),
			k:         byte(k),
			p:         byte(pCount),
			payload:   cp,
		})
	}
	e.count = 0
	e.maxLen = 0
}

func (e *fecEncoder) hasPending() bool { return len(e.pending) > 0 }

func (e *fecEncoder) popPending() (fecParityPacket, bool) {
	if len(e.pending) == 0 {
		return fecParityPacket{}, false
	}
	pkt := e.pending[0]
	e.pending[0] = fecParityPacket{}
	e.pending = e.pending[1:]
	if len(e.pending) == 0 && cap(e.pending) > 32 {
		e.pending = nil
	}
	return pkt, true
}

func appendFecMetaFrame(dst []byte, groupID uint16, shardIdx byte) []byte {
	dst = append(dst, frameFecMeta)
	dst = binary.BigEndian.AppendUint16(dst, groupID)
	return append(dst, shardIdx)
}

func appendFecParityFrame(dst []byte, pkt fecParityPacket) []byte {
	dst = append(dst, frameFecParity)
	dst = binary.BigEndian.AppendUint16(dst, pkt.groupID)
	dst = append(dst, pkt.parityIdx, pkt.k, pkt.p)
	return append(dst, pkt.payload...)
}

// fecRecoveredPacket holds one data packet reconstructed in 0 RTT by RS FEC.
type fecRecoveredPacket struct {
	pktNum uint64
	frames []byte
}

type fecRxGroup struct {
	groupID    uint16
	seq        uint64
	k, p       int
	haveData   uint16
	haveParity uint8
	shardLen   int
	done       bool
	data       [fecMaxK][]byte
	parity     [fecMaxP][]byte
}

// fecDecoder buffers recent FEC groups and reconstructs missing data packets
// in 0 RTT as soon as any K of K+P shards arrive. Owned exclusively by RX.
type fecDecoder struct {
	slots [fecRxSlots]fecRxGroup
	seq   uint64
	total uint64
}

func (d *fecDecoder) getOrCreate(groupID uint16) *fecRxGroup {
	if groupID == 0 {
		return nil
	}
	var oldest *fecRxGroup
	for i := range d.slots {
		g := &d.slots[i]
		if g.groupID == groupID {
			return g
		}
		if oldest == nil || g.seq < oldest.seq {
			oldest = g
		}
	}
	d.seq++
	*oldest = fecRxGroup{groupID: groupID, seq: d.seq}
	return oldest
}

// onData records a received data shard and attempts recovery if parity already arrived.
func (d *fecDecoder) onData(groupID uint16, shardIdx byte, pktNum uint64, frames []byte) []fecRecoveredPacket {
	if int(shardIdx) >= fecMaxK {
		return nil
	}
	g := d.getOrCreate(groupID)
	if g == nil || g.done || g.haveData&(1<<shardIdx) != 0 {
		return nil
	}
	shardLen := fecShardPrefix + len(frames)
	buf := make([]byte, shardLen)
	binary.BigEndian.PutUint64(buf[:8], pktNum)
	binary.BigEndian.PutUint16(buf[8:10], uint16(len(frames)))
	copy(buf[10:], frames)
	g.data[shardIdx] = buf
	g.haveData |= 1 << shardIdx
	if shardLen > g.shardLen {
		g.shardLen = shardLen
	}
	return d.tryRecover(g)
}

// onParity records a received parity shard and attempts recovery.
func (d *fecDecoder) onParity(groupID uint16, parityIdx, k, p byte, payload []byte) []fecRecoveredPacket {
	if k < 1 || int(k) > fecMaxK || p < 1 || int(p) > fecMaxP || parityIdx >= p || len(payload) < fecShardPrefix {
		return nil
	}
	g := d.getOrCreate(groupID)
	if g == nil || g.done || g.haveParity&(1<<parityIdx) != 0 {
		return nil
	}
	if g.k != 0 && (g.k != int(k) || g.p != int(p)) {
		return nil
	}
	g.k = int(k)
	g.p = int(p)
	cp := make([]byte, len(payload))
	copy(cp, payload)
	g.parity[parityIdx] = cp
	g.haveParity |= 1 << parityIdx
	if len(payload) > g.shardLen {
		g.shardLen = len(payload)
	}
	return d.tryRecover(g)
}

func (d *fecDecoder) tryRecover(g *fecRxGroup) []fecRecoveredPacket {
	if g.done || g.k == 0 {
		return nil
	}
	fullMask := uint16((1 << g.k) - 1)
	if g.haveData&fullMask == fullMask {
		g.done = true
		return nil
	}
	haveDataCount := bits.OnesCount16(g.haveData & fullMask)
	haveParityCount := bits.OnesCount8(g.haveParity)
	if haveDataCount+haveParityCount < g.k {
		return nil
	}

	k := g.k
	n := g.shardLen

	// Collect K available rows (all received data rows + needed parity rows).
	var availShards [fecMaxK][]byte
	var mat [fecMaxK][fecMaxK]byte
	var inv [fecMaxK][fecMaxK]byte
	row := 0
	for i := range k {
		if g.haveData&(1<<i) != 0 {
			availShards[row] = g.data[i]
			mat[row][i] = 1
			inv[row][row] = 1
			row++
		}
	}
	for p := 0; p < g.p && row < k; p++ {
		if g.haveParity&(1<<p) != 0 {
			availShards[row] = g.parity[p]
			for c := range k {
				mat[row][c] = gfCauchy[p][c]
			}
			inv[row][row] = 1
			row++
		}
	}
	if row != k {
		return nil
	}

	// Invert the K x K matrix over GF(2^8) via Gauss-Jordan elimination.
	if !gfInvertMatrix(&mat, &inv, k) {
		return nil
	}

	// Reconstruct every missing data shard.
	var recovered []fecRecoveredPacket
	for m := range k {
		if g.haveData&(1<<m) != 0 {
			continue
		}
		out := make([]byte, n)
		for i := range k {
			coeff := inv[m][i]
			if coeff == 0 {
				continue
			}
			src := availShards[i]
			gfMulAdd(out[:len(src)], src, coeff)
		}
		g.data[m] = out
		g.haveData |= 1 << m

		pktNum := binary.BigEndian.Uint64(out[:8])
		origLen := int(binary.BigEndian.Uint16(out[8:10]))
		if pktNum == 0 || pktNum >= 1<<60 || fecShardPrefix+origLen > len(out) {
			continue
		}
		d.total++
		recovered = append(recovered, fecRecoveredPacket{
			pktNum: pktNum,
			frames: out[fecShardPrefix : fecShardPrefix+origLen],
		})
	}
	g.done = true
	return recovered
}

func gfInvertMatrix(a, inv *[fecMaxK][fecMaxK]byte, n int) bool {
	for col := range n {
		// Find pivot row >= col with non-zero entry in column col.
		pivot := -1
		for r := col; r < n; r++ {
			if a[r][col] != 0 {
				pivot = r
				break
			}
		}
		if pivot < 0 {
			return false
		}
		if pivot != col {
			a[col], a[pivot] = a[pivot], a[col]
			inv[col], inv[pivot] = inv[pivot], inv[col]
		}
		scale := gfInv(a[col][col])
		if scale != 1 {
			tbl := &gfMulTable[scale]
			for c := range n {
				a[col][c] = tbl[a[col][c]]
				inv[col][c] = tbl[inv[col][c]]
			}
		}
		for r := range n {
			if r == col {
				continue
			}
			factor := a[r][col]
			if factor == 0 {
				continue
			}
			tbl := &gfMulTable[factor]
			for c := range n {
				a[r][c] ^= tbl[a[col][c]]
				inv[r][c] ^= tbl[inv[col][c]]
			}
		}
	}
	return true
}
