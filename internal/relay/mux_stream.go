package relay

import (
	"errors"
	"io"
	"sync"
)

const (
	muxConnRecvWindow   = 32 << 20 // 32 MiB connection receive window
	muxStreamRecvWindow = 16 << 20 // 16 MiB per-stream receive window (lazy-allocated; prevents OOO stall on high-BDP lossy links)
	muxStreamSendBuf    = 4 << 20  // 4 MiB per-stream send ring buffer
	muxDgramQueueSize   = 512      // per-UDP-stream datagram queue depth
)

type oooChunk struct {
	offset uint64
	data   []byte
}

type dgramFrag struct {
	id   uint16
	frag byte // 1 = head, 2 = tail
	data []byte
}

type outDgram struct {
	id   uint16
	data []byte
}

// muxStream implements a flow-controlled bidirectional reliable stream (TCP)
// or unreliable message stream (UDP) multiplexed over a muxSession.
type muxStream struct {
	id      uint32
	udp     bool
	session *muxSession

	mu sync.Mutex

	// Send side (TCP stream ring buffer).
	sendBuf     []byte // circular buffer of size muxStreamSendBuf (allocated lazily on first Write)
	sendHead    int
	sendLen     int
	sendOffset  uint64 // next byte offset to packetize
	peerMaxData uint64 // peer's per-stream receive limit
	sendFIN     bool   // local caller called CloseWrite
	finSent     bool   // FIN frame has been packetized
	sendReset   bool   // local or peer stopped sending
	resetSent   bool   // FRAME_RESET(finalSize) has been queued for our send side
	sendErr     error
	sendWake    chan struct{} // cap 1, woken when send buffer frees or peerMaxData grows

	// Receive side (TCP stream in-order ring + out-of-order reassembly).
	recvBuf      []byte // circular buffer of contiguous ready bytes
	recvHead     int
	recvLen      int
	readOffset   uint64 // next byte offset to hand to local Read()
	contigOffset uint64 // next contiguous byte offset expected from wire
	localMaxData uint64 // advertised receive window ceiling
	ooo          []oooChunk
	oooBytes     int
	finRecv      bool   // peer sent FIN
	finOffset    uint64 // exact byte offset of peer FIN
	recvReset    bool   // peer sent RESET or session closed
	recvErr      error
	recvWake     chan struct{} // cap 1, woken when contiguous bytes or EOF/reset arrive

	// Unreliable UDP datagram queues (used only when udp == true).
	dgramIn     chan []byte
	dgramOut    chan outDgram
	dgramSeq    uint16
	dgramFrags  [16]dgramFrag
	dgramClosed bool

	// Lifecycle.
	maxRecvOffset uint64
	recvCredited  uint64 // exact bytes already credited to session.connConsumed
	recvFinalized bool   // peer FIN or RESET(finalSize) received and fully credited
	closed        bool
	cancelFn      func() // cancels server-side destination dial if client resets early
}

func newMuxStream(session *muxSession, id uint32, udp bool) *muxStream {
	st := &muxStream{
		id:           id,
		udp:          udp,
		session:      session,
		peerMaxData:  muxStreamRecvWindow,
		localMaxData: muxStreamRecvWindow,
		sendWake:     make(chan struct{}, 1),
		recvWake:     make(chan struct{}, 1),
	}
	if udp {
		st.dgramIn = make(chan []byte, muxDgramQueueSize)
		st.dgramOut = make(chan outDgram, muxDgramQueueSize)
	}
	return st
}

func signalCh(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// Read returns contiguous bytes (TCP) or one whole datagram (UDP).
func (st *muxStream) Read(p []byte) (int, error) {
	if st.udp {
		return st.readDatagram(p)
	}
	var windowUpdate uint64
	var consumed uint64
	for {
		st.mu.Lock()
		if st.recvLen > 0 {
			n := st.copyFromRecvLocked(p)
			st.readOffset += uint64(n)
			if st.readOffset > st.recvCredited {
				consumed = st.readOffset - st.recvCredited
				st.recvCredited = st.readOffset
			}
			// Drain any OOO chunks that now fit into the freed recvBuf.
			st.drainOOOLocked()
			if st.finRecv && st.readOffset >= st.finOffset {
				if st.finOffset > st.recvCredited {
					consumed += st.finOffset - st.recvCredited
					st.recvCredited = st.finOffset
				}
				st.recvFinalized = true
			}
			// Auto-tune per-stream receive window every 25% consumed.
			if !st.finRecv && !st.recvReset && st.localMaxData-st.readOffset <= muxStreamRecvWindow*3/4 {
				st.localMaxData = st.readOffset + muxStreamRecvWindow
				windowUpdate = st.localMaxData
			}
			st.mu.Unlock()
			if windowUpdate > 0 {
				st.session.sendStreamWindowUpdate(st.id, windowUpdate)
			}
			if consumed > 0 {
				st.session.onAppConsumed(consumed)
			}
			return n, nil
		}
		if st.finRecv && st.readOffset >= st.finOffset {
			if st.finOffset > st.recvCredited {
				consumed = st.finOffset - st.recvCredited
				st.recvCredited = st.finOffset
			}
			st.recvFinalized = true
			st.mu.Unlock()
			if consumed > 0 {
				st.session.onAppConsumed(consumed)
			}
			return 0, io.EOF
		}
		if st.recvReset || st.closed {
			err := st.recvErr
			if err == nil {
				err = io.EOF
			}
			st.mu.Unlock()
			return 0, err
		}
		wake := st.recvWake
		st.mu.Unlock()

		select {
		case <-wake:
		case <-st.session.done:
			return 0, errMuxClosed
		}
	}
}

func (st *muxStream) readDatagram(p []byte) (int, error) {
	select {
	case pkt, ok := <-st.dgramIn:
		if !ok {
			return 0, io.EOF
		}
		n := copy(p, pkt)
		return n, nil
	case <-st.session.done:
		return 0, errMuxClosed
	}
}

// Write queues bytes for transmission (TCP) or one whole datagram (UDP).
func (st *muxStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if st.udp {
		return st.writeDatagram(p)
	}
	total := 0
	for len(p) > 0 {
		st.mu.Lock()
		if st.sendFIN || st.sendReset || st.closed {
			err := st.sendErr
			if err == nil {
				err = io.ErrClosedPipe
			}
			st.mu.Unlock()
			return total, err
		}
		if st.sendBuf == nil {
			// Start with 128 KiB and grow on demand up to muxStreamSendBuf (4 MiB)
			// so idle/short streams stay tiny while bulk streams saturate high BDP.
			st.sendBuf = make([]byte, 128<<10)
		}
		space := len(st.sendBuf) - st.sendLen
		if space == 0 && len(st.sendBuf) < muxStreamSendBuf {
			st.growSendBufLocked()
			space = len(st.sendBuf) - st.sendLen
		}
		if space > 0 {
			n := min(len(p), space)
			st.copyToSendLocked(p[:n])
			p = p[n:]
			total += n
			st.mu.Unlock()
			st.session.wakeTX()
			continue
		}
		wake := st.sendWake
		st.mu.Unlock()

		select {
		case <-wake:
		case <-st.session.done:
			return total, errMuxClosed
		}
	}
	return total, nil
}

func (st *muxStream) writeDatagram(p []byte) (int, error) {
	st.mu.Lock()
	if st.closed || st.sendReset || st.dgramClosed {
		st.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	st.dgramSeq++
	id := st.dgramSeq
	st.mu.Unlock()

	cp := make([]byte, len(p))
	copy(cp, p)
	select {
	case st.dgramOut <- outDgram{id: id, data: cp}:
		st.session.wakeTX()
		return len(p), nil
	default:
		// Drop on overflow rather than blocking UDP callers indefinitely.
		return len(p), nil
	}
}

func (st *muxStream) CloseWrite() error {
	if st.udp {
		return nil
	}
	st.mu.Lock()
	if st.sendFIN || st.sendReset || st.closed {
		st.mu.Unlock()
		return nil
	}
	st.sendFIN = true
	st.mu.Unlock()
	st.session.wakeTX()
	return nil
}

func (st *muxStream) Close() error {
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return nil
	}
	st.closed = true
	// If CloseWrite was already called, allow remaining buffered bytes and FIN
	// to finish draining and retransmitting cleanly (TCP FIN-linger semantics).
	sendReset := !st.sendReset && !st.sendFIN && !st.resetSent
	sendStop := !st.udp && !st.finRecv && !st.recvReset && !st.recvFinalized
	var finalSize uint64
	if sendReset {
		st.sendReset = true
		st.resetSent = true
		finalSize = st.sendOffset
		st.sendBuf = nil
		st.sendLen = 0
	}
	st.recvReset = true
	st.recvBuf = nil
	st.recvLen = 0
	st.ooo = nil
	st.oooBytes = 0
	if st.udp && !st.dgramClosed {
		st.dgramClosed = true
		close(st.dgramIn)
	}
	var credit uint64
	if !st.udp && !st.recvFinalized {
		if st.finRecv {
			if st.finOffset > st.recvCredited {
				credit = st.finOffset - st.recvCredited
				st.recvCredited = st.finOffset
			}
			st.recvFinalized = true
		} else if st.maxRecvOffset > st.recvCredited {
			credit = st.maxRecvOffset - st.recvCredited
			st.recvCredited = st.maxRecvOffset
		}
	}
	cancel := st.cancelFn
	st.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if credit > 0 {
		st.session.onAppConsumed(credit)
	}
	signalCh(st.sendWake)
	signalCh(st.recvWake)
	st.session.onStreamLocalClose(st.id, sendReset, finalSize, sendStop)
	return nil
}

func (st *muxStream) canReap() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.closed {
		return false
	}
	if st.udp {
		return true
	}
	sendDone := st.resetSent || (st.finSent && st.sendLen == 0)
	return sendDone && st.recvFinalized
}

func (st *muxStream) isSendReset() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.sendReset
}

func (st *muxStream) denyOnOpen() {
	st.mu.Lock()
	st.closed = true
	st.sendReset = true
	st.resetSent = true
	st.sendErr = ErrDenied
	st.recvReset = true
	st.recvErr = ErrDenied
	if st.udp {
		st.recvFinalized = true
		if !st.dgramClosed {
			st.dgramClosed = true
			close(st.dgramIn)
		}
	}
	st.mu.Unlock()
	signalCh(st.sendWake)
	signalCh(st.recvWake)
}

func (st *muxStream) abortOnSessionClose(err error) {
	if err == nil {
		err = errMuxClosed
	}
	st.mu.Lock()
	st.recvReset = true
	st.recvErr = err
	st.sendReset = true
	st.sendErr = err
	st.recvFinalized = true
	st.resetSent = true
	st.recvBuf = nil
	st.recvLen = 0
	st.ooo = nil
	st.oooBytes = 0
	st.sendBuf = nil
	st.sendLen = 0
	if st.udp && !st.dgramClosed {
		st.dgramClosed = true
		close(st.dgramIn)
	}
	cancel := st.cancelFn
	st.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	signalCh(st.recvWake)
	signalCh(st.sendWake)
}

// Buffer helpers (called with st.mu held).

func (st *muxStream) growSendBufLocked() {
	newCap := min(len(st.sendBuf)*2, muxStreamSendBuf)
	nb := make([]byte, newCap)
	first := min(st.sendLen, len(st.sendBuf)-st.sendHead)
	copy(nb, st.sendBuf[st.sendHead:st.sendHead+first])
	if first < st.sendLen {
		copy(nb[first:], st.sendBuf[:st.sendLen-first])
	}
	st.sendBuf = nb
	st.sendHead = 0
}

func (st *muxStream) copyToSendLocked(p []byte) {
	tail := (st.sendHead + st.sendLen) % len(st.sendBuf)
	first := min(len(p), len(st.sendBuf)-tail)
	copy(st.sendBuf[tail:], p[:first])
	if first < len(p) {
		copy(st.sendBuf, p[first:])
	}
	st.sendLen += len(p)
}

func (st *muxStream) growRecvBufLocked(need int) bool {
	cur := len(st.recvBuf)
	if cur == 0 {
		cur = 64 << 10
	}
	for cur-st.recvLen < need && cur < muxStreamRecvWindow {
		cur = min(cur*2, muxStreamRecvWindow)
	}
	if cur-st.recvLen < need {
		return false
	}
	nb := make([]byte, cur)
	if st.recvLen > 0 {
		first := min(st.recvLen, len(st.recvBuf)-st.recvHead)
		copy(nb, st.recvBuf[st.recvHead:st.recvHead+first])
		if first < st.recvLen {
			copy(nb[first:], st.recvBuf[:st.recvLen-first])
		}
	}
	st.recvBuf = nb
	st.recvHead = 0
	return true
}

func (st *muxStream) appendToRecvLocked(p []byte) bool {
	if len(p) == 0 {
		return true
	}
	if len(st.recvBuf)-st.recvLen < len(p) {
		if !st.growRecvBufLocked(len(p)) {
			return false
		}
	}
	tail := (st.recvHead + st.recvLen) % len(st.recvBuf)
	first := min(len(p), len(st.recvBuf)-tail)
	copy(st.recvBuf[tail:], p[:first])
	if first < len(p) {
		copy(st.recvBuf, p[first:])
	}
	st.recvLen += len(p)
	return true
}

func (st *muxStream) copyFromRecvLocked(p []byte) int {
	n := min(len(p), st.recvLen)
	first := min(n, len(st.recvBuf)-st.recvHead)
	copy(p, st.recvBuf[st.recvHead:st.recvHead+first])
	if first < n {
		copy(p[first:], st.recvBuf[:n-first])
	}
	st.recvHead = (st.recvHead + n) % len(st.recvBuf)
	st.recvLen -= n
	return n
}

// popSendChunk pulls up to maxBytes (bounded by peerMaxData and connBudget)
// from the send ring buffer for packetization. Called by TX goroutine.
func (st *muxStream) popSendChunk(maxBytes int, connBudget uint64) (offset uint64, data []byte, fin bool, ok bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.sendReset || st.finSent {
		return 0, nil, false, false
	}
	var allowed uint64
	if st.peerMaxData > st.sendOffset {
		allowed = st.peerMaxData - st.sendOffset
	}
	limit := uint64(maxBytes)
	if allowed < limit {
		limit = allowed
	}
	if connBudget < limit {
		limit = connBudget
	}
	if st.sendLen > 0 && limit > 0 {
		n := min(st.sendLen, int(limit))
		out := make([]byte, n)
		first := min(n, len(st.sendBuf)-st.sendHead)
		copy(out, st.sendBuf[st.sendHead:st.sendHead+first])
		if first < n {
			copy(out[first:], st.sendBuf[:n-first])
		}
		st.sendHead = (st.sendHead + n) % len(st.sendBuf)
		st.sendLen -= n
		offset = st.sendOffset
		st.sendOffset += uint64(n)
		if st.sendFIN && st.sendLen == 0 {
			fin = true
			st.finSent = true
		}
		signalCh(st.sendWake)
		return offset, out, fin, true
	}
	if st.sendFIN && st.sendLen == 0 && !st.finSent {
		st.finSent = true
		return st.sendOffset, nil, true, true
	}
	return 0, nil, false, false
}

// hasSendWork checks quickly if the stream has data or FIN ready to send.
func (st *muxStream) hasSendWork(connBudget uint64) bool {
	if st.udp {
		return len(st.dgramOut) > 0
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.sendReset || st.finSent {
		return false
	}
	if st.sendLen > 0 && st.peerMaxData > st.sendOffset && connBudget > 0 {
		return true
	}
	return st.sendFIN && st.sendLen == 0
}

// isInteractiveWork reports whether the stream has small latency-sensitive work
// ready to send (TLS handshakes, DoH DNS queries/responses, short HTTP/RPC
// requests, or FINs) that should jump ahead of bulk transfers.
func (st *muxStream) isInteractiveWork(connBudget uint64) bool {
	if st.udp {
		return len(st.dgramOut) > 0
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.sendReset || st.finSent {
		return false
	}
	if st.sendFIN && st.sendLen == 0 {
		return true
	}
	if st.sendLen > 0 && st.peerMaxData > st.sendOffset && connBudget > 0 {
		return st.sendOffset < 16<<10 || st.sendLen <= 2048
	}
	return false
}

// onPeerData delivers an incoming FRAME_DATA / FRAME_DATA|FIN to the stream.
// Returns any connection-window credit to release immediately (when the stream
// is already closed/reset locally) and whether the peer violated flow control.
func (st *muxStream) onPeerData(offset uint64, data []byte, fin bool) (credit uint64, protoErr error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	end := offset + uint64(len(data))
	if st.recvReset || st.closed {
		if end > st.maxRecvOffset {
			st.maxRecvOffset = end
		}
		if !st.recvFinalized {
			if end > st.recvCredited {
				credit = end - st.recvCredited
				st.recvCredited = end
			}
			if fin {
				st.finRecv = true
				st.finOffset = end
				st.recvFinalized = true
			}
		}
		return credit, nil
	}
	if end > st.localMaxData {
		return 0, errMuxFrame
	}
	if end > st.maxRecvOffset {
		st.maxRecvOffset = end
	}
	if fin {
		if st.finRecv && st.finOffset != end {
			return 0, errMuxFrame
		}
		st.finRecv = true
		st.finOffset = end
	}
	if st.finRecv && end > st.finOffset {
		return 0, errMuxFrame
	}

	// Trim already-delivered prefix.
	if end <= st.contigOffset {
		if fin && st.readOffset >= st.finOffset {
			signalCh(st.recvWake)
		}
		return 0, nil
	}
	if offset < st.contigOffset {
		trim := st.contigOffset - offset
		data = data[trim:]
		offset = st.contigOffset
	}

	// Fast path: in-order contiguous delivery directly into recvBuf (zero OOO alloc!).
	if offset == st.contigOffset && len(data) > 0 {
		if st.appendToRecvLocked(data) {
			st.contigOffset += uint64(len(data))
			st.drainOOOLocked()
			signalCh(st.recvWake)
			return 0, nil
		}
	}

	// Out-of-order path: insert non-overlapping slice into sorted ooo list.
	if len(data) > 0 {
		st.insertOOOLocked(offset, data)
		st.drainOOOLocked()
	}
	if st.recvLen > 0 || (st.finRecv && st.contigOffset >= st.finOffset) {
		signalCh(st.recvWake)
	}
	return 0, nil
}

func (st *muxStream) insertOOOLocked(offset uint64, data []byte) int {
	end := offset + uint64(len(data))
	// Check if completely covered or trim overlaps against sorted chunks.
	added := 0
	for i := 0; i < len(st.ooo) && offset < end; i++ {
		c := st.ooo[i]
		cEnd := c.offset + uint64(len(c.data))
		if cEnd <= offset {
			continue
		}
		if c.offset >= end {
			// Insert completely before c.
			cp := make([]byte, end-offset)
			copy(cp, data)
			st.ooo = append(st.ooo, oooChunk{})
			copy(st.ooo[i+1:], st.ooo[i:len(st.ooo)-1])
			st.ooo[i] = oooChunk{offset: offset, data: cp}
			st.oooBytes += len(cp)
			return added + len(cp)
		}
		// Partial overlap: insert prefix before c.offset if any.
		if offset < c.offset {
			prefixLen := c.offset - offset
			cp := make([]byte, prefixLen)
			copy(cp, data[:prefixLen])
			st.ooo = append(st.ooo, oooChunk{})
			copy(st.ooo[i+1:], st.ooo[i:len(st.ooo)-1])
			st.ooo[i] = oooChunk{offset: offset, data: cp}
			st.oooBytes += len(cp)
			added += len(cp)
			i++
		}
		// Advance past c.
		if end <= cEnd {
			return added
		}
		skip := cEnd - offset
		data = data[skip:]
		offset = cEnd
	}
	if offset < end {
		cp := make([]byte, end-offset)
		copy(cp, data)
		st.ooo = append(st.ooo, oooChunk{offset: offset, data: cp})
		st.oooBytes += len(cp)
		added += len(cp)
	}
	return added
}

func (st *muxStream) drainOOOLocked() {
	for len(st.ooo) > 0 {
		c := st.ooo[0]
		cEnd := c.offset + uint64(len(c.data))
		if cEnd <= st.contigOffset {
			st.oooBytes -= len(c.data)
			st.ooo = st.ooo[1:]
			continue
		}
		if c.offset > st.contigOffset {
			break
		}
		slice := c.data[st.contigOffset-c.offset:]
		if !st.appendToRecvLocked(slice) {
			break
		}
		st.contigOffset += uint64(len(slice))
		st.oooBytes -= len(c.data)
		st.ooo = st.ooo[1:]
	}
	if len(st.ooo) == 0 && cap(st.ooo) > 64 {
		st.ooo = nil
	}
}

func (st *muxStream) onPeerDatagram(dgramID uint16, frag byte, data []byte) {
	if !st.udp {
		return
	}
	var assembled []byte
	switch frag {
	case 0:
		assembled = make([]byte, len(data))
		copy(assembled, data)
	case 1, 2:
		st.mu.Lock()
		slot := &st.dgramFrags[dgramID%uint16(len(st.dgramFrags))]
		if slot.id == dgramID && slot.frag != 0 && slot.frag != frag {
			if frag == 1 {
				assembled = make([]byte, len(data)+len(slot.data))
				copy(assembled, data)
				copy(assembled[len(data):], slot.data)
			} else {
				assembled = make([]byte, len(slot.data)+len(data))
				copy(assembled, slot.data)
				copy(assembled[len(slot.data):], data)
			}
			slot.frag = 0
			slot.data = nil
		} else {
			slot.id = dgramID
			slot.frag = frag
			slot.data = append(slot.data[:0], data...)
		}
		st.mu.Unlock()
		if assembled == nil {
			return
		}
	default:
		return
	}

	st.mu.Lock()
	closed := st.dgramClosed
	st.mu.Unlock()
	if closed {
		return
	}
	select {
	case st.dgramIn <- assembled:
	default:
	}
}

func (st *muxStream) onPeerMaxStreamData(limit uint64) {
	st.mu.Lock()
	grew := limit > st.peerMaxData
	if grew {
		st.peerMaxData = limit
	}
	st.mu.Unlock()
	if grew {
		signalCh(st.sendWake)
		st.session.wakeTX()
	}
}

// onPeerReset handles an incoming FRAME_RESET(finalSize), which resets only the
// peer's send direction (our receive direction) per QUIC RESET_STREAM semantics.
// Our own send direction remains independent until local Close/CloseWrite or
// an incoming FRAME_STOP_SENDING.
func (st *muxStream) onPeerReset(err error, finalSize uint64) {
	if err == nil {
		err = errors.New("stream reset by peer")
	}
	var credit uint64
	st.mu.Lock()
	if !st.udp && !st.recvFinalized {
		if finalSize > st.recvCredited {
			credit = finalSize - st.recvCredited
			st.recvCredited = finalSize
		}
		st.recvFinalized = true
	}
	st.recvReset = true
	if st.recvErr == nil {
		st.recvErr = err
	}
	st.recvBuf = nil
	st.recvLen = 0
	st.ooo = nil
	st.oooBytes = 0
	if st.udp {
		st.recvFinalized = true
		st.sendReset = true
		st.resetSent = true
		if st.sendErr == nil {
			st.sendErr = err
		}
		if !st.dgramClosed {
			st.dgramClosed = true
			close(st.dgramIn)
		}
	}
	cancel := st.cancelFn
	st.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if credit > 0 {
		st.session.onAppConsumed(credit)
	}
	signalCh(st.recvWake)
	if st.udp {
		signalCh(st.sendWake)
	}
}

func (st *muxStream) onPeerStopSending() {
	var sendResetBack bool
	var myFinalSize uint64
	st.mu.Lock()
	if !st.udp && !st.finSent && !st.resetSent {
		st.sendReset = true
		st.resetSent = true
		st.sendErr = io.ErrClosedPipe
		st.sendBuf = nil
		st.sendLen = 0
		sendResetBack = true
		myFinalSize = st.sendOffset
	} else {
		st.sendReset = true
		if st.sendErr == nil {
			st.sendErr = io.ErrClosedPipe
		}
	}
	st.mu.Unlock()
	signalCh(st.sendWake)
	if sendResetBack {
		st.session.queueStreamReset(st.id, 0, myFinalSize)
	}
}
