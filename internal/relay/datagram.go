package relay

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/binary"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Mergemat/continuity/internal/flowwire"
)

const (
	datagramHeader = "Continuity-Datagram"
	// IPv6 minimum MTU less IPv6, UDP, association, counter and GCM tag.
	datagramPayload        = 1200
	datagramSize           = datagramPayload + 32
	datagramLease          = 4 * time.Second
	datagramHead    uint64 = 1 << 62
	datagramTail    uint64 = 2 << 62
	datagramProbe   uint64 = 3 << 62
	datagramKind    uint64 = 3 << 62
)

type datagramID [8]byte

// At most two parts per application packet. The next packet never
// waits for a missing part. A slot collision drops the older packet.
type partialPacket struct {
	first uint64
	kind  uint64
	data  []byte
}

// Each admitted association has a fresh random 128-bit context delivered
// inside the authenticated response. Only its first half is used for lookup.
type datagramLink struct {
	id            datagramID
	tx, rx        cipher.AEAD
	send          func([]byte) error
	mu            sync.Mutex
	seq           uint64
	packet        [datagramSize]byte
	nextProbe     atomic.Int64
	highest, seen uint64 // owned by the single receiver
	partial       [16]partialPacket
	since         time.Time
	until         atomic.Int64
}

func newDatagram(st *tls.ConnectionState, token [16]byte, server bool) (*datagramLink, error) {
	if st == nil || !st.HandshakeComplete || !hybridProtocol(st, "h2") {
		return nil, ErrDenied
	}
	keys, err := st.ExportKeyingMaterial("EXPORTER-Continuity-Flow2-Datagram-v1", token[:], 64)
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
	return &datagramLink{id: datagramID(token[:8]), tx: a, rx: b, since: time.Now()}, nil
}

// The probe and application writer share a sequence space. Never reuse
// a counter, even after a failed socket write.
func (l *datagramLink) write(p []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seq >= 1<<32-2 || len(p) > flowwire.MaxPacket {
		return ErrDenied
	}
	switch {
	case len(p) == 0:
		// Test the largest wire packet before moving application data.
		probe := l.packet[16 : 16+datagramPayload]
		clear(probe)
		return l.seal(datagramProbe, probe)
	case len(p) > datagramPayload:
		if err := l.seal(datagramHead, p[:datagramPayload]); err != nil {
			return err
		}
		return l.seal(datagramTail, p[datagramPayload:])
	default:
		return l.seal(0, p)
	}
}

func (l *datagramLink) seal(kind uint64, p []byte) error {
	l.seq++
	seq := l.seq | kind
	packet := l.packet[:]
	copy(packet[:8], l.id[:])
	binary.BigEndian.PutUint64(packet[8:16], seq)
	var nonce [12]byte
	copy(nonce[4:], packet[8:16])
	sealed := l.tx.Seal(packet[:16], nonce[:], p, packet[:16])
	return l.send(sealed)
}

// Authenticate before advancing the window. Packets can be delivered out
// of order and no gap waits for a retransmission.
func (l *datagramLink) open(packet []byte) ([]byte, bool) {
	if len(packet) < 32 || len(packet) > datagramSize || datagramID(packet[:8]) != l.id {
		return nil, false
	}
	wire := binary.BigEndian.Uint64(packet[8:16])
	kind := wire & datagramKind
	seq := wire &^ datagramKind
	if len(packet) == 32 || (kind == datagramProbe || kind == datagramHead) && len(packet) != datagramSize ||
		kind == datagramTail && (seq < 2 || len(packet)-32 > flowwire.MaxPacket-datagramPayload) {
		return nil, false
	}
	if seq == 0 || seq >= 1<<32 {
		return nil, false
	}
	if seq <= l.highest && (l.highest-seq >= 64 || l.seen&(1<<(l.highest-seq)) != 0) {
		return nil, false
	}
	var nonce [12]byte
	copy(nonce[4:], packet[8:16])
	p, err := l.rx.Open(packet[16:16], nonce[:], packet[16:], packet[:16])
	if err != nil {
		return nil, false
	}
	if seq > l.highest {
		l.seen <<= seq - l.highest
		l.highest = seq
	}
	l.seen |= 1 << (l.highest - seq)
	switch kind {
	case datagramProbe:
		return nil, true
	case datagramHead, datagramTail:
		return l.join(seq, kind, p)
	default:
		return p, true
	}
}

// The head and tail have consecutive authenticated sequence numbers.
// The replay window already rejected duplicate individual parts.
func (l *datagramLink) join(seq, kind uint64, p []byte) ([]byte, bool) {
	first := seq
	if kind == datagramTail {
		first--
	}
	if l.highest-first >= 64 {
		return nil, false
	}
	slot := &l.partial[first%uint64(len(l.partial))]
	if slot.first > first {
		return nil, false
	}
	if slot.first != first || slot.kind == kind {
		slot.first, slot.kind = first, kind
		slot.data = append(slot.data[:0], p...)
		return nil, false
	}
	out := make([]byte, 0, len(p)+len(slot.data))
	if kind == datagramHead {
		out = append(out, p...)
		out = append(out, slot.data...)
	} else {
		out = append(out, slot.data...)
		out = append(out, p...)
	}
	slot.first = 0
	return out, true
}

func (l *datagramLink) confirm()     { l.until.Store(int64(time.Since(l.since) + datagramLease)) }
func (l *datagramLink) active() bool { return l != nil && l.until.Load() > int64(time.Since(l.since)) }

// The HTTP stream carries initial and fallback packets. Only a successful
// UDP write consumes a datagram.
type datagramReader struct {
	io.ReadWriteCloser
	link   atomic.Pointer[datagramLink]
	client bool
}

func (r *datagramReader) Read(p []byte) (int, error) {
	for {
		n, err := r.ReadWriteCloser.Read(p)
		if err != nil || n == 0 || n > flowwire.MaxPacket {
			return n, err
		}
		link := r.link.Load()
		if !link.active() {
			// Revalidate only when the application has traffic. Always send
			// this packet on the stream instead of waiting for a reply.
			if r.client && link != nil {
				now := int64(time.Since(link.since))
				if now >= link.nextProbe.Load() {
					link.nextProbe.Store(now + int64(datagramLease))
					link.write(nil)
				}
			}
			return n, nil
		}
		if link.write(p[:n]) != nil {
			link.until.Store(0)
			return n, nil
		}
	}
}
