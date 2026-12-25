package relay

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
)

const (
	muxHeader  = "Continuity-Flow-Mux"
	muxVersion = "v3"

	// Wire header: 1B QUIC Short Header (0x40|protected) + 8B DCID + 8B header-protected pktNum.
	// Trailer: 16B AES-256-GCM tag.
	muxHdrSize  = 17
	muxTagSize  = 16
	muxOverhead = muxHdrSize + muxTagSize

	// Safe IPv6 minimum-MTU payload and optimal 1500-MTU payload.
	// 1360 + 33 = 1393 UDP payload -> 1441 IPv6 / 1421 IPv4 (fits PPPoE & VPN MTUs).
	muxSafePayload   = 1200
	muxTargetPayload = 1360
	muxMaxWire       = muxTargetPayload + muxOverhead

	// Packet frame types.
	framePadding       byte = 0x00
	framePing          byte = 0x01
	framePong          byte = 0x02
	frameAck           byte = 0x03
	frameOpen          byte = 0x04
	frameData          byte = 0x05
	frameDataFin       byte = 0x06
	frameReset         byte = 0x07
	frameStopSending   byte = 0x08
	frameMaxData       byte = 0x09
	frameMaxStreamData byte = 0x0A
	frameDatagram      byte = 0x0B
	frameFecMeta       byte = 0x0C
	frameFecParity     byte = 0x0D
	frameRotateCID     byte = 0x0E

	// Replay protection window: 1024 packets handles ~50ms of reordering at 200+ Mbps.
	muxReplayBits  = 1024
	muxReplayWords = muxReplayBits / 64

	// Max SACK ranges encoded in one ACK frame.
	muxMaxAckRanges = 128
)

var (
	errMuxFrame  = errors.New("invalid mux frame")
	errMuxClosed = errors.New("mux session closed")
)

var muxWirePool = sync.Pool{
	New: func() any {
		b := make([]byte, muxMaxWire+1)
		return &b
	},
}

func getMuxBuf() *[]byte {
	bp := muxWirePool.Get().(*[]byte)
	*bp = (*bp)[:muxMaxWire+1]
	return bp
}

func putMuxBuf(bp *[]byte) {
	if bp != nil && cap(*bp) >= muxMaxWire+1 {
		*bp = (*bp)[:muxMaxWire+1]
		muxWirePool.Put(bp)
	}
}

type muxID [8]byte

// muxCipher owns directional AES-256-GCM AEADs, QUIC-style AES-256 header
// protection (RFC 9001 §5.4.1), lock-free DCID rotation, and 1024-bit replay protection.
type muxCipher struct {
	id         muxID
	txID       atomic.Uint64
	rxID       atomic.Uint64
	prevRxID   atomic.Uint64
	tx, rx     cipher.AEAD
	txHP, rxHP cipher.Block

	// RX replay state (owned exclusively by the single RX goroutine).
	rxHighest uint64
	rxBitmap  [muxReplayWords]uint64
}

func muxIDToUint64(id muxID) uint64 { return binary.BigEndian.Uint64(id[:]) }

func (c *muxCipher) setTXID(id muxID) { c.txID.Store(muxIDToUint64(id)) }

func (c *muxCipher) acceptNewRX(id muxID) {
	next := muxIDToUint64(id)
	cur := c.rxID.Swap(next)
	if cur != next {
		c.prevRxID.Store(cur)
	}
}

func (c *muxCipher) matchesRX(id muxID) bool {
	v := muxIDToUint64(id)
	return v == c.rxID.Load() || v == c.prevRxID.Load()
}

type muxEKM func(label string, context []byte, length int) ([]byte, error)

func newMuxCipher(st *tls.ConnectionState, token [16]byte, server bool) (*muxCipher, error) {
	if st == nil || !st.HandshakeComplete || !hybridProtocolTLS13(st, "h2") {
		return nil, ErrDenied
	}
	return newMuxCipherWithEKM(st.ExportKeyingMaterial, token, server)
}

func newMuxCipherWithEKM(ekm muxEKM, token [16]byte, server bool) (*muxCipher, error) {
	if ekm == nil {
		return nil, ErrDenied
	}
	keys, err := ekm("EXPORTER-Continuity-Flow-Mux-v3", token[:], 128)
	if err != nil {
		return nil, err
	}
	defer clear(keys)
	makeAEAD := func(key []byte) (cipher.AEAD, error) {
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	}
	a, err := makeAEAD(keys[:32])
	if err != nil {
		return nil, err
	}
	b, err := makeAEAD(keys[32:64])
	if err != nil {
		return nil, err
	}
	aHP, err := aes.NewCipher(keys[64:96])
	if err != nil {
		return nil, err
	}
	bHP, err := aes.NewCipher(keys[96:128])
	if err != nil {
		return nil, err
	}
	if server {
		a, b = b, a
		aHP, bHP = bHP, aHP
	}
	mc := &muxCipher{id: muxID(token[:8]), tx: a, rx: b, txHP: aHP, rxHP: bHP}
	v := muxIDToUint64(mc.id)
	mc.txID.Store(v)
	mc.rxID.Store(v)
	mc.prevRxID.Store(v)
	return mc, nil
}

// seal encrypts plaintext into dst (cap >= len(plain)+muxOverhead) and applies
// QUIC v1 Short-Header AES-256 header protection so no plaintext packet number
// or fixed bytes appear on the wire.
// Plaintext may alias dst[muxHdrSize : muxHdrSize+len(plain)] for zero-copy.
func (c *muxCipher) seal(dst []byte, pktNum uint64, plain []byte) []byte {
	dst[0] = 0x40
	binary.BigEndian.PutUint64(dst[1:9], c.txID.Load())
	binary.BigEndian.PutUint64(dst[9:17], pktNum)
	var nonce [12]byte
	copy(nonce[4:], dst[9:17])
	sealed := c.tx.Seal(dst[:muxHdrSize], nonce[:], plain, dst[:muxHdrSize])
	var mask [16]byte
	c.txHP.Encrypt(mask[:], sealed[muxHdrSize:muxHdrSize+16])
	sealed[0] = 0x40 | (mask[0] & 0x3f)
	for i := range 8 {
		sealed[9+i] ^= mask[1+i]
	}
	return sealed
}

// open removes header protection, authenticates and decrypts packet in-place,
// and checks the 1024-bit replay window.
func (c *muxCipher) open(packet []byte) (pktNum uint64, plain []byte, ok bool) {
	if len(packet) <= muxOverhead || len(packet) > muxMaxWire || packet[0]&0xC0 != 0x40 || !c.matchesRX(muxID(packet[1:9])) {
		return 0, nil, false
	}
	var mask [16]byte
	c.rxHP.Encrypt(mask[:], packet[muxHdrSize:muxHdrSize+16])
	var hdr [muxHdrSize]byte
	hdr[0] = 0x40 | ((packet[0] ^ mask[0]) & 0x3f)
	if hdr[0] != 0x40 {
		return 0, nil, false
	}
	copy(hdr[1:9], packet[1:9])
	for i := range 8 {
		hdr[9+i] = packet[9+i] ^ mask[1+i]
	}
	pktNum = binary.BigEndian.Uint64(hdr[9:17])
	if pktNum == 0 || pktNum >= 1<<60 {
		return 0, nil, false
	}
	if pktNum <= c.rxHighest {
		diff := c.rxHighest - pktNum
		if diff >= muxReplayBits {
			return 0, nil, false
		}
		if c.rxBitmap[diff/64]&(1<<(diff%64)) != 0 {
			return 0, nil, false
		}
	}
	var nonce [12]byte
	copy(nonce[4:], hdr[9:17])
	plain, err := c.rx.Open(packet[muxHdrSize:muxHdrSize], nonce[:], packet[muxHdrSize:], hdr[:])
	if err != nil {
		return 0, nil, false
	}
	// Advance replay window only after successful authentication.
	if pktNum > c.rxHighest {
		shift := pktNum - c.rxHighest
		if shift >= muxReplayBits {
			clear(c.rxBitmap[:])
		} else {
			wordShift := int(shift / 64)
			bitShift := uint(shift % 64)
			for i := muxReplayWords - 1; i >= 0; i-- {
				var v uint64
				if i-wordShift >= 0 {
					v = c.rxBitmap[i-wordShift] << bitShift
					if bitShift > 0 && i-wordShift-1 >= 0 {
						v |= c.rxBitmap[i-wordShift-1] >> (64 - bitShift)
					}
				}
				c.rxBitmap[i] = v
			}
		}
		c.rxHighest = pktNum
		c.rxBitmap[0] |= 1
	} else {
		diff := c.rxHighest - pktNum
		c.rxBitmap[diff/64] |= 1 << (diff % 64)
	}
	return pktNum, plain, true
}

// Frame encoding helpers (all append to dst to avoid allocations).

func appendPingFrame(dst []byte, challenge uint64, padLen int) []byte {
	dst = append(dst, framePing)
	dst = binary.BigEndian.AppendUint64(dst, challenge)
	dst = binary.AppendUvarint(dst, uint64(padLen))
	if padLen > 0 {
		n := len(dst)
		dst = dst[:n+padLen]
		clear(dst[n:])
	}
	return dst
}

func appendPongFrame(dst []byte, challenge uint64, observedPayload int) []byte {
	dst = append(dst, framePong)
	dst = binary.BigEndian.AppendUint64(dst, challenge)
	dst = binary.AppendUvarint(dst, uint64(observedPayload))
	return dst
}

func appendOpenFrame(dst []byte, streamID uint32, dstAddr netip.AddrPort, udp bool) []byte {
	dst = append(dst, frameOpen)
	dst = binary.AppendUvarint(dst, uint64(streamID))
	var flags byte
	if udp {
		flags |= 1
	}
	if dstAddr.Addr().Is6() {
		flags |= 2
	}
	dst = append(dst, flags)
	dst = binary.BigEndian.AppendUint16(dst, dstAddr.Port())
	dst = append(dst, dstAddr.Addr().AsSlice()...)
	return dst
}

func openFrameSize(streamID uint32, is6 bool) int {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], uint64(streamID))
	ipLen := 4
	if is6 {
		ipLen = 16
	}
	return 1 + n + 1 + 2 + ipLen
}

func appendDataFrame(dst []byte, streamID uint32, offset uint64, data []byte, fin bool) []byte {
	kind := frameData
	if fin {
		kind = frameDataFin
	}
	dst = append(dst, kind)
	dst = binary.AppendUvarint(dst, uint64(streamID))
	dst = binary.AppendUvarint(dst, offset)
	dst = binary.AppendUvarint(dst, uint64(len(data)))
	return append(dst, data...)
}

func dataFrameHeaderSize(streamID uint32, offset uint64, dataLen int) int {
	var tmp [binary.MaxVarintLen64]byte
	return 1 + binary.PutUvarint(tmp[:], uint64(streamID)) +
		binary.PutUvarint(tmp[:], offset) +
		binary.PutUvarint(tmp[:], uint64(dataLen))
}

func appendResetFrame(dst []byte, streamID uint32, errCode, finalSize uint64) []byte {
	dst = append(dst, frameReset)
	dst = binary.AppendUvarint(dst, uint64(streamID))
	dst = binary.AppendUvarint(dst, errCode)
	return binary.AppendUvarint(dst, finalSize)
}

func appendStopSendingFrame(dst []byte, streamID uint32) []byte {
	dst = append(dst, frameStopSending)
	return binary.AppendUvarint(dst, uint64(streamID))
}

func appendMaxDataFrame(dst []byte, limit uint64) []byte {
	dst = append(dst, frameMaxData)
	return binary.AppendUvarint(dst, limit)
}

func appendMaxStreamDataFrame(dst []byte, streamID uint32, limit uint64) []byte {
	dst = append(dst, frameMaxStreamData)
	dst = binary.AppendUvarint(dst, uint64(streamID))
	return binary.AppendUvarint(dst, limit)
}

func appendDatagramFrame(dst []byte, streamID uint32, dgramID uint16, frag byte, data []byte) []byte {
	dst = append(dst, frameDatagram)
	dst = binary.AppendUvarint(dst, uint64(streamID))
	dst = binary.BigEndian.AppendUint16(dst, dgramID)
	dst = append(dst, frag)
	dst = binary.AppendUvarint(dst, uint64(len(data)))
	return append(dst, data...)
}

func datagramFrameHeaderSize(streamID uint32, dataLen int) int {
	var tmp [binary.MaxVarintLen64]byte
	return 1 + binary.PutUvarint(tmp[:], uint64(streamID)) + 2 + 1 + binary.PutUvarint(tmp[:], uint64(dataLen))
}

func appendRotateCIDFrame(dst []byte, id muxID) []byte {
	dst = append(dst, frameRotateCID)
	return append(dst, id[:]...)
}

func readUvarint(b []byte) (uint64, []byte, error) {
	v, n := binary.Uvarint(b)
	if n <= 0 {
		return 0, nil, errMuxFrame
	}
	return v, b[n:], nil
}
