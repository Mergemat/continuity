package relay

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Mergemat/continuity/internal/flowwire"
)

const (
	muxKeepaliveInterval = 15 * time.Second
	muxIdleSilenceLimit  = 10 * time.Second
	muxMaxAckDelay       = 4 * time.Millisecond
	muxCIDRotateInterval = 60 * time.Second
	muxCIDRotatePackets  = 50000
	muxEarlyStreamBytes  = 4096 // mask inner TLS ClientHello/ServerHello bursts
)

// muxAcceptFunc is called on the server when a client opens a new stream.
// It enforces destination policy and launches destination forwarding.
type muxAcceptFunc func(ctx context.Context, stream *muxStream, dst netip.AddrPort, udp bool) bool

// muxSession runs a bidirectional, congestion-controlled, multiplexed UDP
// transport session shared by all TCP and UDP flows on one TLS connection.
type muxSession struct {
	server bool
	cipher *muxCipher

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	// Underlying UDP transport.
	socket  net.Conn // non-nil on client
	sendRaw func([]byte) error
	peerMu  sync.RWMutex
	peer    netip.AddrPort // learned on server from authenticated packets

	accept      muxAcceptFunc
	onRotateCID func(muxID) bool // server-side hook to register rotated DCID in muxHub

	// Handshake / readiness state.
	ready      atomic.Bool
	readyCh    chan struct{}
	readyOnce  sync.Once
	mtu        atomic.Int32 // muxSafePayload (1200) or muxTargetPayload (1360)
	startedAt  time.Time
	lastRxNano atomic.Int64

	// Stream ID allocation (client only).
	nextStreamID atomic.Uint32

	// Signal channel to wake the single TX goroutine (lock-free).
	txWake chan struct{}

	// mu protects all state below. Never acquire mu while holding muxStream.mu.
	mu sync.Mutex

	// Active streams and round-robin scheduling list.
	streams       map[uint32]*muxStream
	streamOrder   []uint32
	rrCursor      int
	openedStreams map[uint32]struct{} // server-side idempotency for retransmitted OPENs

	// Connection-level flow control.
	connPeerMaxData  uint64
	connSentData     uint64
	connLocalMaxData uint64
	connConsumed     uint64

	// Packet number, loss tracker, ACK tracker, congestion controller, and adaptive FEC.
	nextPktNum uint64
	tracker    packetTracker
	ackRx      ackTracker
	cc         *muxCC
	fecTx      fecEncoder
	fecRx      fecDecoder // owned exclusively by single RX goroutine
	padRNG     uint64     // seeded from crypto/rand for zero-syscall packet-size jitter

	// Outbound priority queues.
	pendingPong     bool
	pongChallenge   uint64
	pongObserved    int
	pendingPing     bool
	pingChallenge   uint64
	pingPadLen      int
	ctrlQueue       []muxFrame // OPEN, RESET, STOP_SENDING, MAX_DATA, MAX_STREAM_DATA
	retransmitQueue []muxFrame // lost reliable frames
	ptoProbeQueue   []muxFrame // PTO probe copies (unremoved from tracker)

	// Timers tracked in TX loop.
	ackDue        time.Time
	lastCIDRotate time.Time
	lastCIDPkt    uint64
	pendingTxCID  muxID
	hasPendingCID bool

	closeOnce sync.Once
}

func newMuxSession(parent context.Context, c *muxCipher, server bool, accept muxAcceptFunc) *muxSession {
	ctx, cancel := context.WithCancel(parent)
	now := time.Now()
	var seed [8]byte
	rand.Read(seed[:])
	rng := binary.BigEndian.Uint64(seed[:])
	if rng == 0 {
		rng = 0x9e3779b97f4a7c15
	}
	s := &muxSession{
		server:           server,
		cipher:           c,
		ctx:              ctx,
		cancel:           cancel,
		done:             make(chan struct{}),
		accept:           accept,
		readyCh:          make(chan struct{}),
		startedAt:        now,
		txWake:           make(chan struct{}, 1),
		streams:          make(map[uint32]*muxStream),
		openedStreams:    make(map[uint32]struct{}),
		connPeerMaxData:  muxConnRecvWindow,
		connLocalMaxData: muxConnRecvWindow,
		cc:               newMuxCC(muxSafePayload, now),
		padRNG:           rng,
		lastCIDRotate:    now,
	}
	s.mtu.Store(muxSafePayload)
	s.lastRxNano.Store(now.UnixNano())
	return s
}

func (s *muxSession) wakeTX() {
	select {
	case s.txWake <- struct{}{}:
	default:
	}
}

func (s *muxSession) markReady(mtu int) {
	if mtu >= muxTargetPayload {
		s.mtu.Store(muxTargetPayload)
		s.mu.Lock()
		s.cc.setMTU(muxTargetPayload)
		s.mu.Unlock()
	}
	s.ready.Store(true)
	s.readyOnce.Do(func() { close(s.readyCh) })
}

func (s *muxSession) isHealthy() bool {
	if !s.ready.Load() || s.ctx.Err() != nil {
		return false
	}
	// If we have had active traffic and zero replies for > muxIdleSilenceLimit,
	// consider UDP degraded until a keepalive PONG arrives.
	s.mu.Lock()
	inFlight := s.tracker.hasAckEliciting()
	oldest := s.tracker.lastAckElicitingTime()
	s.mu.Unlock()
	if inFlight && !oldest.IsZero() && time.Since(time.Unix(0, s.lastRxNano.Load())) > muxIdleSilenceLimit {
		return false
	}
	return true
}

// waitReady waits briefly during startup for the 1-RTT UDP handshake to complete.
func (s *muxSession) waitReady(ctx context.Context, budget time.Duration) bool {
	if s.ready.Load() {
		return true
	}
	if s.ctx.Err() != nil {
		return false
	}
	// Only wait if we're still near session startup so a blocked-UDP network
	// doesn't delay every subsequent stream.
	elapsed := time.Since(s.startedAt)
	if elapsed >= 2*time.Second {
		return false
	}
	rem := min(budget, 2*time.Second-elapsed)
	if rem <= 0 {
		return false
	}
	timer := time.NewTimer(rem)
	defer timer.Stop()
	select {
	case <-s.readyCh:
		return true
	case <-timer.C:
		return s.ready.Load()
	case <-ctx.Done():
		return false
	case <-s.done:
		return false
	}
}

func (s *muxSession) Close() {
	s.closeOnce.Do(func() {
		s.cancel()
		if s.socket != nil {
			s.socket.Close()
		}
		s.mu.Lock()
		closing := make([]*muxStream, 0, len(s.streams))
		for _, st := range s.streams {
			closing = append(closing, st)
		}
		clear(s.streams)
		s.streamOrder = nil
		s.mu.Unlock()
		for _, st := range closing {
			st.abortOnSessionClose(errMuxClosed)
		}
		close(s.done)
	})
}

// OpenStream opens a new client-initiated stream with 0-RTT FRAME_OPEN.
func (s *muxSession) OpenStream(dst netip.AddrPort, udp bool) (*muxStream, error) {
	if s.ctx.Err() != nil {
		return nil, errMuxClosed
	}
	id := s.nextStreamID.Add(1)
	if id == 0 {
		return nil, errMuxClosed
	}
	st := newMuxStream(s, id, udp)
	s.mu.Lock()
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		return nil, errMuxClosed
	}
	s.streams[id] = st
	s.streamOrder = append(s.streamOrder, id)
	s.ctrlQueue = append(s.ctrlQueue, muxFrame{
		kind:     frameOpen,
		streamID: id,
		dst:      dst,
		udp:      udp,
	})
	s.mu.Unlock()
	s.wakeTX()
	return st, nil
}

func (s *muxSession) sendStreamWindowUpdate(streamID uint32, limit uint64) {
	s.mu.Lock()
	s.ctrlQueue = append(s.ctrlQueue, muxFrame{
		kind:     frameMaxStreamData,
		streamID: streamID,
		limit:    limit,
	})
	s.mu.Unlock()
	s.wakeTX()
}

func (s *muxSession) onAppConsumed(n uint64) {
	if n == 0 {
		return
	}
	s.mu.Lock()
	s.connConsumed += n
	var sendUpdate bool
	if s.connLocalMaxData-s.connConsumed <= muxConnRecvWindow*3/4 {
		s.connLocalMaxData = s.connConsumed + muxConnRecvWindow
		sendUpdate = true
	}
	if sendUpdate {
		s.ctrlQueue = append(s.ctrlQueue, muxFrame{
			kind:  frameMaxData,
			limit: s.connLocalMaxData,
		})
	}
	s.mu.Unlock()
	if sendUpdate {
		s.wakeTX()
	}
}

func (s *muxSession) queueStreamReset(id uint32, errCode, finalSize uint64) {
	s.mu.Lock()
	s.ctrlQueue = append(s.ctrlQueue, muxFrame{kind: frameReset, streamID: id, errCode: errCode, offset: finalSize})
	s.mu.Unlock()
	s.wakeTX()
}

func (s *muxSession) onStreamLocalClose(id uint32, sendReset bool, finalSize uint64, sendStop bool) {
	s.mu.Lock()
	if sendReset {
		s.ctrlQueue = append(s.ctrlQueue, muxFrame{kind: frameReset, streamID: id, errCode: 0, offset: finalSize})
	}
	if sendStop {
		s.ctrlQueue = append(s.ctrlQueue, muxFrame{kind: frameStopSending, streamID: id})
	}
	s.reapClosedStreamsLocked()
	s.mu.Unlock()
	s.wakeTX()
}

func (s *muxSession) reapClosedStreamsLocked() {
	for id, st := range s.streams {
		if !st.canReap() {
			continue
		}
		if s.hasInFlightStreamLocked(id) {
			continue
		}
		delete(s.streams, id)
	}
}

func (s *muxSession) hasInFlightStreamLocked(id uint32) bool {
	for _, f := range s.ctrlQueue {
		if f.streamID == id {
			return true
		}
	}
	for _, f := range s.retransmitQueue {
		if f.streamID == id {
			return true
		}
	}
	for _, p := range s.tracker.sent {
		for _, f := range p.frames {
			if f.streamID == id {
				return true
			}
		}
	}
	return false
}

// startClient launches the client RX, TX, and initial MTU-probing handshake loops.
func (s *muxSession) startClient(c net.Conn) {
	s.socket = c
	s.sendRaw = func(b []byte) error {
		_, err := c.Write(b)
		return err
	}
	go s.runTX()
	go s.runClientRX(c)
	go s.runClientHandshake()
}

// startServer launches the server RX (from datagramHub inbox) and TX loops.
func (s *muxSession) startServer(socket *net.UDPConn, box *muxInbox) {
	s.sendRaw = func(b []byte) error {
		s.peerMu.RLock()
		peer := s.peer
		s.peerMu.RUnlock()
		if !peer.IsValid() {
			return errMuxClosed
		}
		_, err := socket.WriteToUDPAddrPort(b, peer)
		return err
	}
	go s.runTX()
	go s.runServerRX(box)
}

func (s *muxSession) sendProbe(targetPayload int) {
	var b [8]byte
	rand.Read(b[:])
	chal := binary.BigEndian.Uint64(b[:])
	padLen := 0
	if targetPayload > 0 {
		var tmp [binary.MaxVarintLen64]byte
		padLen = max(0, targetPayload-11)
		for padLen > 0 && 1+8+binary.PutUvarint(tmp[:], uint64(padLen))+padLen > targetPayload {
			padLen--
		}
		for 1+8+binary.PutUvarint(tmp[:], uint64(padLen+1))+padLen+1 <= targetPayload {
			padLen++
		}
	}
	s.mu.Lock()
	s.pendingPing = true
	s.pingChallenge = chal
	s.pingPadLen = padLen
	s.mu.Unlock()
	s.wakeTX()
}

func (s *muxSession) runClientHandshake() {
	// Rapid startup probes tolerate startup loss and auto-detect 1360B vs 1200B MTU
	// in 1 RTT even under 15%+ packet loss.
	probes := []struct {
		wait time.Duration
		mtu  int
	}{
		{0, muxTargetPayload},
		{30 * time.Millisecond, muxTargetPayload},
		{70 * time.Millisecond, muxSafePayload},
		{120 * time.Millisecond, muxSafePayload},
		{200 * time.Millisecond, muxSafePayload},
		{300 * time.Millisecond, muxSafePayload},
	}
	for _, p := range probes {
		if p.wait > 0 {
			timer := time.NewTimer(p.wait)
			select {
			case <-s.readyCh:
				timer.Stop()
				goto steady
			case <-s.done:
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		if s.ready.Load() {
			goto steady
		}
		s.sendProbe(p.mtu)
	}

steady:
	// Keepalive & periodic re-probe if UDP was initially blocked or silent.
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			if !s.ready.Load() {
				s.sendProbe(muxSafePayload)
				continue
			}
			// Keep NAT binding warm while session is alive.
			last := time.Unix(0, s.lastRxNano.Load())
			if time.Since(last) >= muxKeepaliveInterval {
				s.sendProbe(0)
			}
		}
	}
}

func (s *muxSession) runClientRX(c net.Conn) {
	defer s.Close()
	var ackScratch [muxMaxAckRanges]ackRange
	buf := make([]byte, muxMaxWire+64)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		s.handlePacket(buf[:n], netip.AddrPort{}, ackScratch[:])
	}
}

func (s *muxSession) runServerRX(box *muxInbox) {
	defer s.Close()
	var ackScratch [muxMaxAckRanges]ackRange
	for {
		select {
		case <-s.ctx.Done():
			return
		case msg := <-box.queue:
			s.handlePacket((*msg.buf)[:msg.n], msg.src, ackScratch[:])
			putMuxBuf(msg.buf)
		}
	}
}

func (s *muxSession) handlePacket(wire []byte, src netip.AddrPort, ackScratch []ackRange) {
	pktNum, plain, ok := s.cipher.open(wire)
	if !ok {
		return
	}
	// When the server receives a client packet already using the rotated DCID,
	// commit the new outbound DCID on the server side too.
	if s.server {
		gotID := muxID(wire[1:9])
		s.mu.Lock()
		if s.hasPendingCID && gotID == s.pendingTxCID {
			s.cipher.setTXID(gotID)
			s.hasPendingCID = false
		}
		s.mu.Unlock()
	}
	now := time.Now()
	s.lastRxNano.Store(now.UnixNano())

	if s.server && src.IsValid() {
		s.peerMu.RLock()
		cur := s.peer
		s.peerMu.RUnlock()
		if cur != src {
			s.peerMu.Lock()
			// Allow client UDP NAT rebinding from the same authenticated source IP.
			if !s.peer.IsValid() || s.peer.Addr() == src.Addr() {
				s.peer = src
			}
			s.peerMu.Unlock()
		}
	}

	observedLen := len(plain)
	ackEliciting, immediateAck, needWake, suppressAck, recovered := s.processFrames(now, pktNum, plain, observedLen, ackScratch, false)

	// Record every authenticated packet number in ackRx (with ackEliciting=false
	// for parity/ACK-only packets) so non-ack-eliciting parity packets never punch
	// artificial gaps in SACK ranges or trigger spurious immediate ACKs.
	// Never record packets whose frames were rejected due to a missing FRAME_OPEN
	// (suppressAck), otherwise the sender will treat dropped data as delivered!
	if !suppressAck {
		s.mu.Lock()
		s.ackRx.onReceive(pktNum, now, ackEliciting)
		if ackEliciting {
			if immediateAck {
				s.ackRx.immediate = true
			}
			ackEvery := 2
			if s.cc.maxBw > 50*1024*1024 {
				ackEvery = 4
			}
			if s.ackRx.immediate || s.ackRx.ackEliciting >= ackEvery {
				needWake = true
			} else if s.ackDue.IsZero() {
				s.ackDue = now.Add(muxMaxAckDelay)
				needWake = true
			}
		}
		s.mu.Unlock()
	}

	// Deliver any packets recovered in 0 RTT via RS FEC, acknowledge their
	// original packet numbers so the sender doesn't waste bandwidth retransmitting
	// them, and increment fecRecovered so CC/FEC tracks the true physical loss rate.
	for _, rec := range recovered {
		recAck, recImm, recWake, recSuppress, _ := s.processFrames(now, rec.pktNum, rec.frames, len(rec.frames), ackScratch, true)
		if recWake {
			needWake = true
		}
		if recAck && !recSuppress {
			s.mu.Lock()
			s.ackRx.onReceive(rec.pktNum, now, true)
			s.ackRx.fecRecovered++
			if recImm {
				s.ackRx.immediate = true
			}
			needWake = true
			s.mu.Unlock()
		}
	}

	if needWake {
		s.wakeTX()
	}
}

func (s *muxSession) processFrames(now time.Time, pktNum uint64, b []byte, observedLen int, ackScratch []ackRange, isRecovered bool) (ackEliciting, immediateAck, needWake, suppressAck bool, recovered []fecRecoveredPacket) {
	for len(b) > 0 {
		kind := b[0]
		b = b[1:]
		switch kind {
		case framePadding:
			continue

		case frameFecMeta:
			if len(b) < 3 {
				return
			}
			groupID := binary.BigEndian.Uint16(b[:2])
			shardIdx := b[2]
			b = b[3:]
			if !isRecovered {
				if recs := s.fecRx.onData(groupID, shardIdx, pktNum, b); len(recs) > 0 {
					recovered = append(recovered, recs...)
				}
			}

		case frameFecParity:
			if len(b) < 5 {
				return
			}
			groupID := binary.BigEndian.Uint16(b[:2])
			parityIdx := b[2]
			k := b[3]
			p := b[4]
			payload := b[5:]
			b = nil
			if !isRecovered {
				if recs := s.fecRx.onParity(groupID, parityIdx, k, p, payload); len(recs) > 0 {
					recovered = append(recovered, recs...)
				}
			}

		case framePing:
			if len(b) < 8 {
				return
			}
			chal := binary.BigEndian.Uint64(b[:8])
			b = b[8:]
			padLen, rest, err := readUvarint(b)
			if err != nil || padLen > uint64(len(rest)) {
				return
			}
			b = rest[padLen:]
			s.mu.Lock()
			s.pendingPong = true
			s.pongChallenge = chal
			s.pongObserved = observedLen
			if observedLen >= muxTargetPayload {
				s.mtu.Store(muxTargetPayload)
				s.cc.setMTU(muxTargetPayload)
			}
			s.mu.Unlock()
			if s.ready.Load() {
				ackEliciting = true
				immediateAck = true
			}
			needWake = true

		case framePong:
			if len(b) < 8 {
				return
			}
			_ = binary.BigEndian.Uint64(b[:8])
			b = b[8:]
			obs, rest, err := readUvarint(b)
			if err != nil {
				return
			}
			b = rest
			s.markReady(int(obs))
			needWake = true

		case frameAck:
			ack, rest, err := parseAckFrame(b, ackScratch)
			if err != nil {
				return
			}
			b = rest
			s.mu.Lock()
			lost := s.tracker.onAck(now, ack, s.cc)
			if len(lost) > 0 {
				s.requeueLostLocked(lost)
			}
			s.reapClosedStreamsLocked()
			s.mu.Unlock()
			needWake = true

		case frameOpen:
			ackEliciting = true
			immediateAck = true
			sid, rest, err := readUvarint(b)
			if err != nil || sid == 0 || sid > 0xffffffff || len(rest) < 3 {
				return
			}
			flags := rest[0]
			port := binary.BigEndian.Uint16(rest[1:3])
			rest = rest[3:]
			isUDP := flags&1 != 0
			isV6 := flags&2 != 0
			ipLen := 4
			if isV6 {
				ipLen = 16
			}
			if len(rest) < ipLen {
				return
			}
			ip, ipOK := netip.AddrFromSlice(rest[:ipLen])
			b = rest[ipLen:]
			if !ipOK || port == 0 {
				return
			}
			if s.server {
				s.handleOpen(uint32(sid), netip.AddrPortFrom(ip, port), isUDP)
			}

		case frameData, frameDataFin:
			ackEliciting = true
			fin := kind == frameDataFin
			if fin {
				immediateAck = true
			}
			sid, rest, err := readUvarint(b)
			if err != nil || sid == 0 || sid > 0xffffffff {
				return
			}
			offset, rest, err := readUvarint(rest)
			if err != nil {
				return
			}
			dlen, rest, err := readUvarint(rest)
			if err != nil || dlen > uint64(len(rest)) {
				return
			}
			payload := rest[:dlen]
			b = rest[dlen:]

			s.mu.Lock()
			st := s.streams[uint32(sid)]
			_, opened := s.openedStreams[uint32(sid)]
			s.mu.Unlock()
			if st == nil && s.server && !opened {
				// FRAME_OPEN for this stream hasn't arrived yet (reordered/lost).
				// Suppress ACK recording completely so the sender retransmits this
				// packet after OPEN arrives.
				return false, false, needWake, true, recovered
			}
			if st != nil && !st.udp {
				credit, err := st.onPeerData(offset, payload, fin)
				if credit > 0 {
					s.onAppConsumed(credit)
				}
				if err != nil {
					st.onPeerReset(err, offset+uint64(len(payload)))
					st.Close()
				}
			}

		case frameReset:
			ackEliciting = true
			immediateAck = true
			sid, rest, err := readUvarint(b)
			if err != nil {
				return
			}
			_, rest, err = readUvarint(rest)
			if err != nil {
				return
			}
			finalSize, rest, err := readUvarint(rest)
			if err != nil {
				return
			}
			b = rest
			s.mu.Lock()
			st := s.streams[uint32(sid)]
			s.mu.Unlock()
			if st != nil {
				st.onPeerReset(io.ErrClosedPipe, finalSize)
				s.mu.Lock()
				s.reapClosedStreamsLocked()
				s.mu.Unlock()
			}

		case frameStopSending:
			ackEliciting = true
			sid, rest, err := readUvarint(b)
			if err != nil {
				return
			}
			b = rest
			s.mu.Lock()
			st := s.streams[uint32(sid)]
			s.mu.Unlock()
			if st != nil {
				st.onPeerStopSending()
			}

		case frameMaxData:
			ackEliciting = true
			limit, rest, err := readUvarint(b)
			if err != nil {
				return
			}
			b = rest
			s.mu.Lock()
			if limit > s.connPeerMaxData {
				s.connPeerMaxData = limit
				needWake = true
			}
			s.mu.Unlock()

		case frameMaxStreamData:
			ackEliciting = true
			sid, rest, err := readUvarint(b)
			if err != nil {
				return
			}
			limit, rest, err := readUvarint(rest)
			if err != nil {
				return
			}
			b = rest
			s.mu.Lock()
			st := s.streams[uint32(sid)]
			s.mu.Unlock()
			if st != nil {
				st.onPeerMaxStreamData(limit)
			}

		case frameDatagram:
			// Unreliable UDP datagram: no retransmission, optional ACK for RTT.
			sid, rest, err := readUvarint(b)
			if err != nil || len(rest) < 3 {
				return
			}
			dgramID := binary.BigEndian.Uint16(rest[:2])
			frag := rest[2]
			dlen, rest, err := readUvarint(rest[3:])
			if err != nil || dlen > uint64(len(rest)) {
				return
			}
			payload := rest[:dlen]
			b = rest[dlen:]
			s.mu.Lock()
			st := s.streams[uint32(sid)]
			s.mu.Unlock()
			if st != nil && st.udp {
				st.onPeerDatagram(dgramID, frag, payload)
			}

		case frameRotateCID:
			ackEliciting = true
			immediateAck = true
			if len(b) < 8 {
				return
			}
			var newID muxID
			copy(newID[:], b[:8])
			b = b[8:]
			if !s.server {
				s.cipher.acceptNewRX(newID)
				s.cipher.setTXID(newID)
				needWake = true
			}

		default:
			return
		}
	}
	return ackEliciting, immediateAck, needWake, suppressAck, recovered
}

func (s *muxSession) handleOpen(streamID uint32, dst netip.AddrPort, udp bool) {
	s.mu.Lock()
	if _, seen := s.openedStreams[streamID]; seen {
		s.mu.Unlock()
		return
	}
	s.openedStreams[streamID] = struct{}{}
	// Bound closed-ID memory if a session runs for millions of flows.
	if len(s.openedStreams) > 65536 {
		clear(s.openedStreams)
		for id := range s.streams {
			s.openedStreams[id] = struct{}{}
		}
		s.openedStreams[streamID] = struct{}{}
	}
	st := newMuxStream(s, streamID, udp)
	s.streams[streamID] = st
	s.streamOrder = append(s.streamOrder, streamID)
	s.mu.Unlock()

	if s.accept == nil || !s.accept(s.ctx, st, dst, udp) {
		st.denyOnOpen()
		s.mu.Lock()
		s.ctrlQueue = append(s.ctrlQueue, muxFrame{kind: frameReset, streamID: streamID, errCode: 1, offset: 0})
		if !udp {
			s.ctrlQueue = append(s.ctrlQueue, muxFrame{kind: frameStopSending, streamID: streamID})
		}
		s.reapClosedStreamsLocked()
		s.mu.Unlock()
		s.wakeTX()
	}
}

func (s *muxSession) requeueLostLocked(lost []*sentPacket) {
	for _, p := range lost {
		for _, f := range p.frames {
			// Skip data/FIN for streams that have already been closed/reset.
			if f.kind == frameData || f.kind == frameDataFin {
				st, alive := s.streams[f.streamID]
				if !alive || st.isSendReset() {
					continue
				}
			}
			s.retransmitQueue = append(s.retransmitQueue, f)
		}
	}
}

// runTX is the single writer goroutine owning packet assembly, pacing,
// RACK loss timers, PTO, delayed ACKs, and round-robin stream scheduling.
func (s *muxSession) runTX() {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()

	var wire [muxMaxWire]byte

	for {
		if s.ctx.Err() != nil {
			return
		}
		now := time.Now()
		nextWake := s.drainTX(now, wire[:])

		if nextWake.IsZero() {
			select {
			case <-s.ctx.Done():
				return
			case <-s.txWake:
			}
			continue
		}
		wait := time.Until(nextWake)
		if wait <= 0 {
			continue
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(wait)
		select {
		case <-s.ctx.Done():
			return
		case <-s.txWake:
		case <-timer.C:
		}
	}
}

func (s *muxSession) drainTX(now time.Time, wire []byte) time.Time {
	mtu := int(s.mtu.Load())
	// Send up to 64 packets per wake loop before re-checking context/timers.
	for burst := 0; burst < 64; burst++ {
		now = time.Now()
		s.mu.Lock()

		// 0. Server-initiated periodic QUIC DCID rotation (every 60s or 50k packets)
		// to prevent long-lived static Connection ID correlation.
		if s.server && s.onRotateCID != nil && !s.hasPendingCID && s.nextPktNum > 0 &&
			(now.Sub(s.lastCIDRotate) >= muxCIDRotateInterval || s.nextPktNum-s.lastCIDPkt >= muxCIDRotatePackets) {
			var newID muxID
			rand.Read(newID[:])
			if newID != (muxID{}) && s.onRotateCID(newID) {
				s.cipher.acceptNewRX(newID)
				s.pendingTxCID = newID
				s.hasPendingCID = true
				s.lastCIDRotate = now
				s.lastCIDPkt = s.nextPktNum
				s.ctrlQueue = append(s.ctrlQueue, muxFrame{
					kind: frameRotateCID,
					data: append([]byte(nil), newID[:]...),
				})
			}
		}

		// 1. Check RACK time-based loss timer.
		if lost := s.tracker.detectTimedOutLosses(now, s.cc); len(lost) > 0 {
			s.requeueLostLocked(lost)
		}

		// 2. Check PTO timer.
		var ptoDue time.Time
		if s.tracker.hasAckEliciting() {
			lastSent := s.tracker.lastAckElicitingTime()
			if s.tracker.lastPTO.After(lastSent) {
				lastSent = s.tracker.lastPTO
			}
			ptoDue = lastSent.Add(s.cc.ptoDuration(s.tracker.ptoCount))
			if !now.Before(ptoDue) {
				s.tracker.ptoCount++
				s.tracker.totalPTOs++
				s.tracker.lastPTO = now
				probes := s.tracker.oldestForPTO(2)
				for _, p := range probes {
					for _, f := range p.frames {
						if f.kind == frameData || f.kind == frameDataFin {
							st, alive := s.streams[f.streamID]
							if !alive || st.isSendReset() {
								continue
							}
						}
						s.ptoProbeQueue = append(s.ptoProbeQueue, f)
					}
				}
				if len(s.ptoProbeQueue) == 0 {
					// Keepalive ping if no frames left.
					s.pendingPing = true
					s.pingPadLen = 0
				}
				ptoDue = now.Add(s.cc.ptoDuration(s.tracker.ptoCount))
			}
		}

		// 3. Emit any queued FEC parity packets immediately so they travel in
		// the same flight as their data block for 0-RTT recovery, deducting
		// their wire bytes from the pacer so parity never overflows router queues.
		if parity, ok := s.fecTx.popPending(); ok {
			plain := appendFecParityFrame(wire[muxHdrSize:muxHdrSize], parity)
			s.nextPktNum++
			pktNum := s.nextPktNum
			sealed := s.cipher.seal(wire, pktNum, plain)
			s.cc.onParitySent(now, len(sealed))
			sendFn := s.sendRaw
			s.mu.Unlock()
			if sendFn != nil {
				_ = sendFn(sealed)
			}
			continue
		}

		// 4. Determine what needs to be sent right now.
		ackEvery := 2
		if s.cc.maxBw > 50*1024*1024 {
			ackEvery = 4
		}
		ackReady := s.ackRx.hasPackets && (s.ackRx.immediate || s.ackRx.ackEliciting >= ackEvery || (!s.ackDue.IsZero() && !now.Before(s.ackDue)))
		hasImmediateCtrl := s.pendingPong || s.pendingPing || ackReady || len(s.ctrlQueue) > 0 || len(s.ptoProbeQueue) > 0
		hasDataWork := len(s.retransmitQueue) > 0 || s.hasActiveStreamWorkLocked()

		if !hasImmediateCtrl && !hasDataWork {
			// Flush partial FEC tail (>= 1 packet) before going idle so stream tails
			// and final FIN packets get 0-RTT loss recovery instead of tail RTT stalls.
			if s.fecTx.count >= 1 {
				s.fecTx.flushTail()
				if s.fecTx.hasPending() {
					s.mu.Unlock()
					continue
				}
			}
			// Nothing to send right now. Compute earliest timer wakeup.
			wake := earliestTime(s.ackDue, s.tracker.lossTime, ptoDue)
			s.mu.Unlock()
			return wake
		}

		// Check congestion window & pacing for data/retransmit packets.
		// Pure ACKs, PONGs, PINGs, and PTO probes bypass cwnd/pacing so recovery never stalls!
		// Give retransmissions 15% extra cwnd headroom so lost holes close immediately.
		hasRetransmit := len(s.retransmitQueue) > 0
		allowRetransmit := hasRetransmit && s.cc.bytesInFly <= s.cc.cwnd()*115/100
		allowNewData := s.hasActiveStreamWorkLocked() && s.cc.canSend(mtu)
		allowData := allowRetransmit || allowNewData
		var paceWait time.Duration
		if allowData {
			paceWait = s.cc.pacingDelay(now, mtu)
			if paceWait > 0 {
				allowData = false
			}
		}
		if !hasImmediateCtrl && !allowData {
			var paceDue time.Time
			if paceWait > 0 {
				paceDue = now.Add(paceWait)
			}
			wake := earliestTime(s.ackDue, s.tracker.lossTime, ptoDue, paceDue)
			s.mu.Unlock()
			return wake
		}

		// 5. Assemble one UDP packet (in-place inside wire[muxHdrSize:]).
		// When adaptive FEC is active and this packet can carry reliable frames,
		// reserve fecMetaHdrLen bytes at the start and fecReserve bytes of MTU
		// headroom so the resulting parity packet fits inside mtu cleanly.
		// If the head of retransmitQueue was packed before FEC turned on and
		// needs full mtu, send this packet without FEC so it never stalls.
		var fecGroupID uint16
		var fecShardIdx byte
		fecCandidate := false
		fecPlainLimit := mtu - fecReserve - fecMetaHdrLen
		retransmitNeedsFullMTU := len(s.retransmitQueue) > 0 && muxFrameWireSize(s.retransmitQueue[0]) > fecPlainLimit
		if allowData && !s.pendingPing && !retransmitNeedsFullMTU {
			fecGroupID, fecShardIdx, fecCandidate = s.fecTx.startOrContinue(s.cc.lossRate, s.cc.lossFilled)
		}
		bodyStart := muxHdrSize
		maxPlain := mtu
		if fecCandidate {
			bodyStart = muxHdrSize + fecMetaHdrLen
			maxPlain = fecPlainLimit
		}
		plain := wire[bodyStart:bodyStart]
		ackEliciting := false
		hasPing := false
		var trackedFrames []muxFrame

		// Priority 1: PONG / PING.
		if s.pendingPong {
			plain = appendPongFrame(plain, s.pongChallenge, s.pongObserved)
			s.pendingPong = false
		}
		if s.pendingPing {
			var tmp [binary.MaxVarintLen64]byte
			pingSize := 1 + 8 + binary.PutUvarint(tmp[:], uint64(s.pingPadLen)) + s.pingPadLen
			if len(plain)+pingSize <= muxTargetPayload {
				// Allow MTU probe PING up to muxTargetPayload even before mtu upgrades.
				if len(plain)+pingSize > maxPlain {
					maxPlain = muxTargetPayload
				}
				plain = appendPingFrame(plain, s.pingChallenge, s.pingPadLen)
				s.pendingPing = false
				hasPing = true
				if s.ready.Load() && s.tracker.hasAckEliciting() {
					ackEliciting = true
				}
			}
		}

		// Priority 2: ACK (coalesced into data packets whenever any packets are pending!).
		if s.ackRx.hasPackets && (ackReady || s.ackRx.ackEliciting > 0) && len(plain)+16 < maxPlain {
			before := len(plain)
			plain = s.ackRx.appendFrame(plain, now, min(512, maxPlain-len(plain)))
			if len(plain) > before {
				s.ackDue = time.Time{}
			}
		}

		// Priority 3: Control frames (OPEN, MAX_DATA, MAX_STREAM_DATA, RESET, STOP_SENDING).
		for len(s.ctrlQueue) > 0 {
			f := s.ctrlQueue[0]
			need := muxFrameWireSize(f)
			if len(plain)+need > maxPlain {
				break
			}
			plain = appendMuxFrame(plain, f)
			trackedFrames = append(trackedFrames, f)
			ackEliciting = true
			s.ctrlQueue = s.ctrlQueue[1:]
		}
		if len(s.ctrlQueue) == 0 && cap(s.ctrlQueue) > 64 {
			s.ctrlQueue = nil
		}

		// Priority 4: PTO probes (and fragmented UDP datagram tails).
		for len(s.ptoProbeQueue) > 0 {
			f := s.ptoProbeQueue[0]
			need := muxFrameWireSize(f)
			if len(plain)+need > maxPlain {
				if len(plain) == 0 {
					// Shouldn't happen, drop oversized frame to prevent wedge.
					s.ptoProbeQueue = s.ptoProbeQueue[1:]
				}
				break
			}
			plain = appendMuxFrame(plain, f)
			if f.kind != frameDatagram {
				ackEliciting = true
			}
			s.ptoProbeQueue = s.ptoProbeQueue[1:]
		}
		if len(s.ptoProbeQueue) == 0 && cap(s.ptoProbeQueue) > 64 {
			s.ptoProbeQueue = nil
		}

		// Priority 5: Retransmissions (highest priority data!).
		if allowData {
			for len(s.retransmitQueue) > 0 {
				f := s.retransmitQueue[0]
				if f.kind == frameData || f.kind == frameDataFin {
					st, alive := s.streams[f.streamID]
					if !alive || st.isSendReset() {
						s.retransmitQueue = s.retransmitQueue[1:]
						continue
					}
				}
				need := muxFrameWireSize(f)
				if len(plain)+need > maxPlain {
					break
				}
				plain = appendMuxFrame(plain, f)
				trackedFrames = append(trackedFrames, f)
				ackEliciting = true
				s.retransmitQueue = s.retransmitQueue[1:]
			}
			if len(s.retransmitQueue) == 0 && cap(s.retransmitQueue) > 128 {
				s.retransmitQueue = nil
			}
		}

		// Priority 6: Unreliable UDP datagrams + round-robin stream DATA frames.
		earlyStream := false
		if allowData && allowNewData && maxPlain-len(plain) >= 24 {
			plain, trackedFrames, ackEliciting, earlyStream = s.packStreamDataLocked(plain, maxPlain, trackedFrames, ackEliciting)
		}

		if len(plain) == 0 {
			wake := earliestTime(s.ackDue, s.tracker.lossTime, ptoDue)
			s.mu.Unlock()
			return wake
		}

		// Mask inner TLS handshake bursts (first 4 KiB of any new TCP stream) with
		// randomized QUIC padding so inner ClientHello/ServerHello sizes cannot be
		// fingerprinted by TLS-in-TLS ML classifiers.
		if earlyStream && !hasPing && maxPlain-len(plain) >= 16 {
			s.padRNG ^= s.padRNG << 13
			s.padRNG ^= s.padRNG >> 7
			s.padRNG ^= s.padRNG << 17
			room := maxPlain - len(plain)
			padLen := 16 + int(s.padRNG%uint64(room-15))
			n := len(plain)
			plain = plain[:n+padLen]
			clear(plain[n:])
		}

		// If we couldn't fill cwnd because no more app data is waiting, mark app-limited.
		if allowData && !s.hasActiveStreamWorkLocked() && len(s.retransmitQueue) == 0 {
			s.cc.markAppLimited()
		}

		s.nextPktNum++
		pktNum := s.nextPktNum

		// Attach FEC metadata only when this packet carries tracked reliable frames.
		useFec := fecCandidate && ackEliciting && len(trackedFrames) > 0
		var fecWait uint64
		fecK, fecP := 0, 0
		var fullPlain []byte
		if useFec {
			fecK = s.fecTx.targetK
			fecP = s.fecTx.targetP
			fecWait = uint64((fecK - 1 - int(fecShardIdx)) + fecP + 2)
			s.fecTx.addDataShard(pktNum, plain)
			appendFecMetaFrame(wire[muxHdrSize:muxHdrSize], fecGroupID, fecShardIdx)
			fullPlain = wire[muxHdrSize : bodyStart+len(plain)]
		} else {
			if bodyStart != muxHdrSize {
				copy(wire[muxHdrSize:], plain)
			}
			fullPlain = wire[muxHdrSize : muxHdrSize+len(plain)]
			// Add light random QUIC-style padding on small non-probe packets
			// so ACK/OPEN/RESET packet sizes do not form a fixed fingerprint.
			if !hasPing && len(fullPlain) < 160 && mtu-len(fullPlain) >= 16 {
				s.padRNG ^= s.padRNG << 13
				s.padRNG ^= s.padRNG >> 7
				s.padRNG ^= s.padRNG << 17
				padLen := 8 + int(s.padRNG%uint64(min(56, mtu-len(fullPlain)-8)))
				n := len(fullPlain)
				fullPlain = wire[muxHdrSize : muxHdrSize+n+padLen]
				clear(fullPlain[n:])
			}
		}

		sealed := s.cipher.seal(wire, pktNum, fullPlain)
		pktSize := len(sealed)
		wireSize := pktSize
		if useFec && fecK > 0 {
			wireSize = pktSize * (fecK + fecP) / fecK
		}

		if ackEliciting {
			delAt, delTimeAt, firstAt, appLim := s.cc.onPacketSent(now, pktSize, true)
			s.tracker.onSent(&sentPacket{
				pktNum:              pktNum,
				sentAt:              now,
				size:                pktSize,
				wireSize:            wireSize,
				ackEliciting:        true,
				fecWait:             fecWait,
				deliveredAtSend:     delAt,
				deliveredTimeAtSend: delTimeAt,
				firstSentAtSend:     firstAt,
				isAppLimited:        appLim,
				frames:              trackedFrames,
			})
		} else {
			s.cc.onPacketSent(now, pktSize, false)
		}

		sendFn := s.sendRaw
		s.mu.Unlock()

		// Write outside mu so socket I/O never blocks RX/ACK handling!
		if sendFn != nil {
			_ = sendFn(sealed)
		}
	}
	// Hit max burst (64 packets); yield briefly by returning now so loop continues immediately.
	return time.Now()
}

func (s *muxSession) hasActiveStreamWorkLocked() bool {
	var connBudget uint64
	if s.connPeerMaxData > s.connSentData {
		connBudget = s.connPeerMaxData - s.connSentData
	}
	for _, st := range s.streams {
		if st.hasSendWork(connBudget) {
			return true
		}
	}
	return false
}

func (s *muxSession) packStreamDataLocked(plain []byte, maxPlain int, tracked []muxFrame, ackEliciting bool) ([]byte, []muxFrame, bool, bool) {
	n := len(s.streamOrder)
	if n == 0 {
		return plain, tracked, ackEliciting, false
	}

	// Prune closed streams occasionally from streamOrder.
	live := 0
	for _, id := range s.streamOrder {
		if _, ok := s.streams[id]; ok {
			s.streamOrder[live] = id
			live++
		}
	}
	s.streamOrder = s.streamOrder[:live]
	if live == 0 {
		s.rrCursor = 0
		return plain, tracked, ackEliciting, false
	}
	if s.rrCursor >= live {
		s.rrCursor = 0
	}

	earlyStream := false
	// Pass 0: prioritize small interactive streams (DoH DNS, TLS handshakes,
	// short RPCs, UDP datagrams) so bulk transfers never stall latency-sensitive flows.
	for pass := range 2 {
		interactiveOnly := pass == 0
		for tried := 0; tried < live && maxPlain-len(plain) >= 24; tried++ {
			idx := (s.rrCursor + tried) % live
			st := s.streams[s.streamOrder[idx]]
			if st == nil {
				continue
			}
			var connBudget uint64
			if s.connPeerMaxData > s.connSentData {
				connBudget = s.connPeerMaxData - s.connSentData
			}
			if interactiveOnly && !st.isInteractiveWork(connBudget) {
				continue
			}
			if st.udp {
				// Pull one UDP datagram if available.
				select {
				case dg := <-st.dgramOut:
					hdr := datagramFrameHeaderSize(st.id, len(dg.data))
					avail := maxPlain - len(plain)
					if hdr+len(dg.data) <= avail {
						plain = appendDatagramFrame(plain, st.id, dg.id, 0, dg.data)
						s.rrCursor = (idx + 1) % live
						return plain, tracked, ackEliciting, earlyStream
					}
					// Fragment large UDP datagram (> ~1300B, up to 2048B) across 2 packets.
					if len(plain) == 0 && len(dg.data) <= flowwire.MaxPacket {
						half := min(len(dg.data), maxPlain-datagramFrameHeaderSize(st.id, maxPlain))
						if half > 0 && half < len(dg.data) {
							plain = appendDatagramFrame(plain, st.id, dg.id, 1, dg.data[:half])
							tail := dg.data[half:]
							s.ptoProbeQueue = append(s.ptoProbeQueue, muxFrame{
								kind:     frameDatagram,
								streamID: st.id,
								offset:   uint64(dg.id),
								errCode:  2, // frag=2
								data:     tail,
							})
							s.rrCursor = (idx + 1) % live
							return plain, tracked, ackEliciting, earlyStream
						}
					}
					// Doesn't fit alongside existing frames; leave for next packet.
					select {
					case st.dgramOut <- dg:
					default:
					}
					return plain, tracked, ackEliciting, earlyStream
				default:
					continue
				}
			}

			// Reserve worst-case varint header (~18 bytes) before computing payload budget.
			avail := maxPlain - len(plain)
			hdrEstimate := 20
			if avail <= hdrEstimate {
				break
			}
			maxPayload := avail - hdrEstimate
			off, chunk, fin, ok := st.popSendChunk(maxPayload, connBudget)
			if !ok {
				continue
			}
			if off < muxEarlyStreamBytes {
				earlyStream = true
			}
			kind := frameData
			if fin {
				kind = frameDataFin
			}
			plain = appendDataFrame(plain, st.id, off, chunk, fin)
			s.connSentData += uint64(len(chunk))
			tracked = append(tracked, muxFrame{
				kind:     kind,
				streamID: st.id,
				offset:   off,
				data:     chunk,
				fin:      fin,
			})
			ackEliciting = true
			s.rrCursor = (idx + 1) % live
			// If this stream produced a full chunk, packet is full; otherwise keep coalescing!
			if maxPlain-len(plain) < 32 {
				return plain, tracked, ackEliciting, earlyStream
			}
		}
	}
	return plain, tracked, ackEliciting, earlyStream
}

func muxFrameWireSize(f muxFrame) int {
	switch f.kind {
	case frameOpen:
		return openFrameSize(f.streamID, f.dst.Addr().Is6())
	case frameData, frameDataFin:
		return dataFrameHeaderSize(f.streamID, f.offset, len(f.data)) + len(f.data)
	case frameReset:
		return 1 + 3*binary.MaxVarintLen64
	case frameStopSending:
		return 1 + binary.MaxVarintLen64
	case frameMaxData:
		return 1 + binary.MaxVarintLen64
	case frameMaxStreamData:
		return 1 + 2*binary.MaxVarintLen64
	case frameDatagram:
		return datagramFrameHeaderSize(f.streamID, len(f.data)) + len(f.data)
	case frameRotateCID:
		return 1 + 8
	default:
		return 0
	}
}

func appendMuxFrame(dst []byte, f muxFrame) []byte {
	switch f.kind {
	case frameOpen:
		return appendOpenFrame(dst, f.streamID, f.dst, f.udp)
	case frameData:
		return appendDataFrame(dst, f.streamID, f.offset, f.data, false)
	case frameDataFin:
		return appendDataFrame(dst, f.streamID, f.offset, f.data, true)
	case frameReset:
		return appendResetFrame(dst, f.streamID, f.errCode, f.offset)
	case frameStopSending:
		return appendStopSendingFrame(dst, f.streamID)
	case frameMaxData:
		return appendMaxDataFrame(dst, f.limit)
	case frameMaxStreamData:
		return appendMaxStreamDataFrame(dst, f.streamID, f.limit)
	case frameDatagram:
		return appendDatagramFrame(dst, f.streamID, uint16(f.offset), byte(f.errCode), f.data)
	case frameRotateCID:
		var id muxID
		copy(id[:], f.data)
		return appendRotateCIDFrame(dst, id)
	default:
		return dst
	}
}

func earliestTime(times ...time.Time) time.Time {
	var best time.Time
	for _, t := range times {
		if t.IsZero() {
			continue
		}
		if best.IsZero() || t.Before(best) {
			best = t
		}
	}
	return best
}

// muxInbox carries pooled wire buffers from datagramHub to a server muxSession.
type muxPacketMsg struct {
	src netip.AddrPort
	buf *[]byte
	n   int
}

type muxInbox struct {
	ip    netip.Addr
	queue chan muxPacketMsg
}

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64<<10)
		return &b
	},
}

// bridgeMuxStream copies bidirectionally between a muxStream and a local
// socket/connection, supporting independent TCP half-close and whole UDP datagrams.
func bridgeMuxStream(ctx context.Context, st *muxStream, local io.ReadWriteCloser, udp bool) error {
	defer st.Close()
	defer local.Close()
	stop := context.AfterFunc(ctx, func() {
		st.Close()
		local.Close()
	})
	defer stop()

	if udp {
		errCh := make(chan error, 2)
		go func() {
			buf := make([]byte, flowwire.MaxPacket+1)
			for {
				n, err := local.Read(buf)
				if n > 0 && n <= flowwire.MaxPacket {
					if _, we := st.Write(buf[:n]); we != nil {
						errCh <- we
						return
					}
				}
				if err != nil {
					errCh <- err
					return
				}
			}
		}()
		go func() {
			buf := make([]byte, flowwire.MaxPacket+1)
			for {
				n, err := st.Read(buf)
				if n > 0 {
					if _, we := local.Write(buf[:n]); we != nil {
						errCh <- we
						return
					}
				}
				if err != nil {
					errCh <- err
					return
				}
			}
		}()
		err := <-errCh
		st.Close()
		local.Close()
		<-errCh
		if err == io.EOF {
			return nil
		}
		return err
	}

	upDone := make(chan error, 1)
	go func() {
		bp := copyBufPool.Get().(*[]byte)
		defer copyBufPool.Put(bp)
		_, err := io.CopyBuffer(st, local, *bp)
		if err == nil {
			err = st.CloseWrite()
		} else {
			st.Close()
		}
		upDone <- err
	}()

	bp := copyBufPool.Get().(*[]byte)
	_, downErr := io.CopyBuffer(local, st, *bp)
	copyBufPool.Put(bp)
	if downErr == nil {
		if cw, ok := local.(interface{ CloseWrite() error }); ok {
			downErr = cw.CloseWrite()
		}
	} else {
		local.Close()
		st.Close()
	}

	upErr := <-upDone
	if downErr != nil {
		return downErr
	}
	return upErr
}
