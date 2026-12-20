package relay

import (
	"encoding/binary"
	"math/bits"
	"time"

	"github.com/Mergemat/continuity/internal/flowwire"
)

// Systematic erasure coding. Data records travel immediately, including on a
// short or interrupted block. A final partial block is shortened at EOF.
const (
	parityBit    uint64 = 1 << 63
	groupWidth          = 32
	stripeLanes         = 8
	stripePrefix        = 2 * groupWidth
	parityCount         = 8
	symbolSize          = downloadPayload + 2
)

// Cauchy coefficients over GF(256), primitive polynomial 0x11d. Every
// square submatrix is invertible, so any k received rows can restore
// k missing data records. These operations cover payloads and lengths.
var products, inverses = fieldTables()

func fieldTables() ([256][256]byte, [256]byte) {
	var table [256][256]byte
	var inverse [256]byte
	for a := range 256 {
		for b := range 256 {
			var v byte
			for x, y := a, b; y != 0; y >>= 1 {
				if y&1 != 0 {
					v ^= byte(x)
				}
				x <<= 1
				if x >= 256 {
					x ^= 0x11d
				}
			}
			table[a][b] = v
			if v == 1 {
				inverse[a] = byte(b)
			}
		}
	}
	return table, inverse
}

func factor(row, col int) byte { return inverses[(groupWidth+row)^col] }
func addSymbol(dst, src []byte, c byte) {
	m := &products[c]
	for i, x := range src {
		dst[i] ^= m[x]
	}
}
func addRecord(dst []byte, src []byte, c byte) {
	dst[0] ^= products[c][byte(len(src)>>8)]
	dst[1] ^= products[c][byte(len(src))]
	addSymbol(dst[2:], src, c)
}

type parityGroup struct {
	stride uint64
	start  uint64
	count  int
	rows   [parityCount][symbolSize]byte
}

func (g *parityGroup) add(data []byte, rows int) {
	for row := range rows {
		addRecord(g.rows[row][:], data, factor(row, g.count))
	}
	g.count++
}
func (g *parityGroup) packet(row int) []byte {
	var b [downloadPrefix + symbolSize]byte
	binary.BigEndian.PutUint64(b[:], parityBit|((g.start+uint64(g.count-1)*g.stride-1)<<3)|uint64(row))
	copy(b[downloadPrefix:], g.rows[row][:])
	return b[:]
}

// The first two blocks stay narrow so handshake and short responses
// never wait for a large stripe. Then consecutive records rotate through
// independent groups. Data still leaves immediately in sequence order.
func stripe(id uint64, expanded bool) (base, stride uint64) {
	if !expanded || id <= stripePrefix {
		return (id-1)/groupWidth*groupWidth + 1, 1
	}
	const span = stripeLanes * groupWidth
	return id - (id-stripePrefix-1)%span, stripeLanes
}

type parityStripe struct {
	groups [stripeLanes]*parityGroup
	rows   int
}

// Select the coding budget once per stripe. Even a single missing
// record can otherwise stop delivery for a full round trip. Only
// encode rows that can actually be transmitted.
func (p *downloadPath) parityRows(id uint64) int {
	if p.expanded && p.current() >= 384 {
		if p.lossy.Load() {
			return parityCount / 2
		}
		if id > stripePrefix {
			return 1
		}
	} else if p.lossy.Load() {
		return parityCount
	}
	return 0
}

func (f *downloadFlight) protect(id uint64, data []byte) error {
	base, stride := stripe(id, f.path.expanded)
	if id == base {
		f.parity = nil
		if rows := f.path.parityRows(id); rows > 0 {
			if id < f.track.protectTo {
				rows = parityCount
			}
			f.parity = &parityStripe{rows: rows}
		}
	}
	if f.parity == nil {
		return nil
	}
	lane := (id - base) % stride
	g := f.parity.groups[lane]
	if id == base+lane {
		g = &parityGroup{start: id, stride: stride}
		f.parity.groups[lane] = g
	}
	if g == nil || id != g.start+uint64(g.count)*stride {
		// A TLS record broke this run. Never code across a gap.
		f.parity = nil
		return nil
	}
	g.add(data, f.parity.rows)
	if id+1 == base+groupWidth*stride {
		return f.finishBlock()
	}
	return nil
}

// Send parity in the same lane order as the data. A burst spanning
// the data/parity boundary then costs each lane roughly equal erasures.
func (f *downloadFlight) finishBlock() error {
	stripe := f.parity
	f.parity = nil
	if stripe == nil {
		return nil
	}
	groups := stripe.groups
	for row := range stripe.rows {
		// A short final row occupies a prefix of the lanes.
		packets := 0
		for _, g := range groups {
			if g == nil || g.start == 1 && g.count <= 4 || row*groupWidth >= g.count*parityCount {
				break
			}
			packets++
		}
		if packets == 0 {
			break
		}
		if f.path.expanded {
			delay, ok := f.path.chargeRow(time.Now(), packets)
			if !ok {
				break
			}
			if delay > 0 {
				time.Sleep(delay)
			}
		}
		for _, g := range groups[:packets] {
			if err := f.link.write(g.packet(row)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Keep a bounded history of recently received datagrams. Older gaps still
// use ordinary selective retransmission. The per-stream reader owns p.
type parityWindow struct {
	expanded bool
	groups   [stripeLanes * 2]*receivedGroup
}
type receivedGroup struct {
	stride    uint64
	start     uint64
	data      [groupWidth][]byte
	rows      [parityCount][]byte
	present   uint32
	available uint8
	width     int
}

func (w *parityWindow) recover(p []byte, deliver func([]byte) error) error {
	if len(p) <= downloadPrefix {
		return flowwire.ErrRecord
	}
	raw := binary.BigEndian.Uint64(p)
	id := raw
	if raw&parityBit != 0 {
		if len(p) != downloadPrefix+symbolSize {
			return flowwire.ErrRecord
		}
		id = ((raw &^ parityBit) >> 3) + 1
	} else if id == 0 || len(p) > downloadPrefix+downloadPayload {
		return flowwire.ErrRecord
	}
	base, stride := stripe(id, w.expanded)
	lane := (id - base) % stride
	start := base + lane
	col := int((id - start) / stride)
	index := ((base-1)/groupWidth + lane) % uint64(len(w.groups))
	g := w.groups[index]
	if g == nil {
		g = new(receivedGroup)
		w.groups[index] = g
	}
	if start < g.start || start == g.start && g.present == ^uint32(0) {
		return nil
	}
	if start != g.start {
		*g = receivedGroup{start: start, stride: stride}
	}
	if raw&parityBit != 0 {
		width := col + 1
		col = int(raw & (parityCount - 1))
		if col >= (width*parityCount+groupWidth-1)/groupWidth || (g.width != 0 && g.width != width) {
			return flowwire.ErrRecord
		}
		if g.width == 0 {
			if g.present>>width != 0 {
				return flowwire.ErrRecord
			}
			g.width = width
			g.present |= ^uint32(0) << width
		}
		if g.available&(1<<col) != 0 {
			return nil
		}
		g.available |= 1 << col
		g.rows[col] = p[downloadPrefix:]
	} else {
		if g.present&(1<<col) != 0 {
			return nil
		}
		g.present |= 1 << col
		g.data[col] = p[downloadPrefix:]
	}
	missing := bits.OnesCount32(^g.present)
	if missing > bits.OnesCount8(g.available) {
		return nil
	}
	if missing > 0 {
		if err := g.restore(missing, deliver); err != nil {
			return err
		}
	}
	*g = receivedGroup{start: start, present: ^uint32(0)}
	return nil
}

// Eliminate the known data, then solve only the missing columns. Received
// parity buffers belong to this decoder and are used as scratch space.
func (g *receivedGroup) restore(n int, deliver func([]byte) error) error {
	var cols [parityCount]int
	var equations [parityCount][parityCount]byte
	var rhs [parityCount][]byte
	missing := ^g.present
	rows := g.available
	for i := range n {
		cols[i] = bits.TrailingZeros32(missing)
		missing &= missing - 1
	}
	for i := range n {
		row := bits.TrailingZeros8(rows)
		rows &= rows - 1
		rhs[i] = g.rows[row]
		for j := range n {
			equations[i][j] = factor(row, cols[j])
		}
		for col, p := range g.data {
			if p != nil {
				addRecord(rhs[i], p, factor(row, col))
			}
		}
	}
	for i := range n {
		scale := inverses[equations[i][i]]
		if scale == 0 {
			return flowwire.ErrRecord
		}
		for k := i; k < n; k++ {
			equations[i][k] = products[scale][equations[i][k]]
		}
		for k, v := range rhs[i] {
			rhs[i][k] = products[scale][v]
		}
		for j := range n {
			if j == i {
				continue
			}
			coefficient := equations[j][i]
			addSymbol(equations[j][i:n], equations[i][i:n], coefficient)
			addSymbol(rhs[j], rhs[i], coefficient)
		}
	}
	for i := range n {
		size := int(binary.BigEndian.Uint16(rhs[i]))
		if size == 0 || size > downloadPayload {
			return flowwire.ErrRecord
		}
		p := binary.BigEndian.AppendUint64(nil, g.start+uint64(cols[i])*g.stride)
		if err := deliver(append(p, rhs[i][2:2+size]...)); err != nil {
			return err
		}
	}
	return nil
}
