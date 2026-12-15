package relay

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Mergemat/continuity/internal/ports"
	"github.com/quic-go/quic-go"
)

const (
	udpProtocol = "continuity-udp-v1"
	udpPath     = "/udp"
	maxPayload  = 2048
	maxPacket   = maxPayload + 22
	udpIdle     = 60 * time.Second
	splitAt     = 1050
)

func udpHeader(dst []byte, addr netip.AddrPort) []byte {
	kind := byte(1)
	if addr.Addr().Is6() {
		kind = 4
	}
	dst = append(dst, 0, 0, 0, kind)
	dst = append(dst, addr.Addr().AsSlice()...)
	return binary.BigEndian.AppendUint16(dst, addr.Port())
}

// Only numeric destinations. Do not resolve names or accept SOCKS fragments.
func parseUDP(packet []byte) (netip.AddrPort, []byte, bool) {
	return parseGrantedUDP(packet, ports.Set{})
}
func parseGrantedUDP(packet []byte, extra ports.Set) (netip.AddrPort, []byte, bool) {
	var zero netip.AddrPort
	if len(packet) < 10 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return zero, nil, false
	}
	end := 8
	switch packet[3] {
	case 1:
	case 4:
		end = 20
	default:
		return zero, nil, false
	}
	if len(packet) <= end+2 || len(packet) > end+2+maxPayload {
		return zero, nil, false
	}
	ip, _ := netip.AddrFromSlice(packet[4:end])
	port := binary.BigEndian.Uint16(packet[end : end+2])
	if !extra.AllowsUDP(port) || ip.Is4In6() || !public(ip) {
		return zero, nil, false
	}
	return netip.AddrPortFrom(ip, port), packet[end+2:], true
}

type datagrams interface {
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
}
type packetSender struct {
	stream  datagrams
	seq     atomic.Uint32
	split   *atomic.Uint64
	repair  *repairEncoder
	retry   *retryPeer
	records *recordWriter
}

// SendDatagram copies the frame before returning. Concurrent sends
// (including replies from different peers) borrow separate buffers.
var splitBuffers = sync.Pool{New: func() any { return new([splitAt + 5]byte) }}

// Preserve single-frame delivery whenever the current path allows it.
// On small paths, even a QUIC Initial may require two HTTP datagrams.
func (s *packetSender) send(p []byte) error {
	if len(p) > maxPacket {
		return io.ErrShortBuffer
	}
	if s.records != nil {
		return s.records.send(p)
	}
	if s.repair != nil {
		return s.repair.send(s, p)
	}
	if s.retry != nil {
		if len(p) < 11 {
			return io.ErrShortBuffer
		}
		return s.retry.send(s, p)
	}
	return s.raw(p)
}

func (s *packetSender) raw(p []byte) error {
	err := s.stream.SendDatagram(p)
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[*quic.DatagramTooLargeError](err); !ok || len(p) <= splitAt || len(p) > maxRepair {
		return err
	}
	id := s.seq.Add(1)
	buf := splitBuffers.Get().(*[splitAt + 5]byte)
	defer func() { clear(buf[:]); splitBuffers.Put(buf) }()
	binary.BigEndian.PutUint32(buf[1:], id)
	for i, part := range [][]byte{p[:splitAt], p[splitAt:]} {
		buf[0] = byte(i + 1)
		if err := s.stream.SendDatagram(append(buf[:5], part...)); err != nil {
			return err
		}
	}
	if s.split != nil {
		s.split.Add(1)
	}
	return nil
}

type fragment struct {
	id   uint32
	kind byte
	data []byte
	when time.Time
}
type assembler struct {
	slots          [64]fragment
	packet         []byte
	halves, joined uint64
	repair         *repairDecoder
	retry          *retryPeer
}

// One outstanding half per slot. Lost halves expire, collisions evict,
// and any negotiated recovery operates on whole packets.
func (a *assembler) accept(b []byte, now time.Time) []byte {
	if len(b) == 0 {
		return nil
	}
	limit := maxPacket
	if a.repair != nil || a.retry != nil {
		limit = maxRepair
	}
	if b[0] == 0 || a.repair != nil && b[0] >= repairFirst || a.retry != nil && b[0] >= retryData {
		if len(b) > limit {
			return nil
		}
		return b
	}
	if len(b) <= 5 || b[0] > 2 ||
		(b[0] == 1 && len(b) != 5+splitAt) ||
		(b[0] == 2 && len(b) > 5+limit-splitAt) {
		return nil
	}
	id := binary.BigEndian.Uint32(b[1:])
	a.halves++
	slot := &a.slots[id%uint32(len(a.slots))]
	if slot.kind == 0 || slot.id != id || slot.kind == b[0] || now.Sub(slot.when) > time.Second {
		*slot = fragment{id, b[0], b[5:], now}
		return nil
	}
	first, last := slot.data, b[5:]
	if b[0] == 1 {
		first, last = last, first
	}
	*slot = fragment{}
	// Delivery is synchronous. The caller consumes the result before
	// the next accept, so keep one scratch packet per fragmented stream.
	if a.packet == nil {
		a.packet = make([]byte, limit)
	}
	a.joined++
	copy(a.packet, first)
	copy(a.packet[len(first):], last)
	return a.packet[:len(first)+len(last)]
}

// deliver must consume its slices before returning.
func (a *assembler) receivePackets(ctx context.Context, stream datagrams, extra ports.Set, deliver func(netip.AddrPort, []byte, []byte)) {
	if a.repair != nil {
		a.repair.extra = extra
	}
	for ctx.Err() == nil {
		b, err := stream.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		now := time.Now()
		packet := a.accept(b, now)
		if a.retry != nil {
			a.retry.receive(now, packet, extra, deliver)
			continue
		}
		var recovered []byte
		if a.repair != nil {
			packet, recovered = a.repair.accept(packet, now)
		}
		if dst, payload, ok := parseGrantedUDP(packet, extra); ok {
			deliver(dst, packet, payload)
		}
		if recovered != nil {
			if dst, payload, ok := parseGrantedUDP(recovered, extra); ok {
				a.repair.recovered++
				deliver(dst, recovered, payload)
			}
		}
	}
}
