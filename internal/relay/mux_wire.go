package relay

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
)

const (
	muxHeader  = "Continuity-Flow-Mux"
	muxVersion = "v2"

	// Wire header: 8B session ID + 8B packet number. Trailer: 16B AES-GCM tag.
	muxHdrSize  = 16
	muxTagSize  = 16
	muxOverhead = muxHdrSize + muxTagSize

	// Safe IPv6 minimum-MTU payload and optimal 1500-MTU payload.
	// 1360 + 32 = 1392 UDP payload -> 1440 IPv6 / 1420 IPv4 (fits PPPoE & VPN MTUs).
	muxSafePayload   = 1200
	muxTargetPayload = 1360
	muxMaxWire       = muxTargetPayload + muxOverhead

	// Packet frame types.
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

// muxCipher owns directional AES-256-GCM AEADs and 1024-bit replay protection.
type muxCipher struct {
	id     muxID
	tx, rx cipher.AEAD

	// RX replay state (owned exclusively by the single RX goroutine).
	rxHighest uint64
	rxBitmap  [muxReplayWords]uint64
}

func newMuxCipher(st *tls.ConnectionState, token [16]byte, server bool) (*muxCipher, error) {
	if st == nil || !st.HandshakeComplete || !hybridProtocol(st, "h2") {
		return nil, ErrDenied
	}
	keys, err := st.ExportKeyingMaterial("EXPORTER-Continuity-Flow-Mux-v1", token[:], 64)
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
	b, err := makeAEAD(keys[32:])
	if err != nil {
		return nil, err
	}
	if server {
		a, b = b, a
	}
	return &muxCipher{id: muxID(token[:8]), tx: a, rx: b}, nil
}

// seal encrypts plaintext into dst (which must have cap >= len(plain)+muxOverhead).
// Plaintext may alias dst[muxHdrSize : muxHdrSize+len(plain)] for zero-copy in-place encryption.
func (c *muxCipher) seal(dst []byte, pktNum uint64, plain []byte) []byte {
	copy(dst[:8], c.id[:])
	binary.BigEndian.PutUint64(dst[8:16], pktNum)
	var nonce [12]byte
	copy(nonce[4:], dst[8:16])
	return c.tx.Seal(dst[:muxHdrSize], nonce[:], plain, dst[:muxHdrSize])
}

// open authenticates and decrypts packet in-place, checking the 1024-bit replay window.
func (c *muxCipher) open(packet []byte) (pktNum uint64, plain []byte, ok bool) {
	if len(packet) <= muxOverhead || len(packet) > muxMaxWire || muxID(packet[:8]) != c.id {
		return 0, nil, false
	}
	pktNum = binary.BigEndian.Uint64(packet[8:16])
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
	copy(nonce[4:], packet[8:16])
	plain, err := c.rx.Open(packet[muxHdrSize:muxHdrSize], nonce[:], packet[muxHdrSize:], packet[:muxHdrSize])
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

func readUvarint(b []byte) (uint64, []byte, error) {
	v, n := binary.Uvarint(b)
	if n <= 0 {
		return 0, nil, errMuxFrame
	}
	return v, b[n:], nil
}
