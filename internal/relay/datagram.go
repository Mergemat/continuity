package relay

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync/atomic"
	"time"

	"continuity.local/continuity/internal/ports"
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
	stream datagrams
	seq    atomic.Uint32
}

// Preserve single-frame delivery whenever the current path allows it.
// On small paths, even a QUIC Initial may require two HTTP datagrams.
func (s *packetSender) send(p []byte) error {
	err := s.stream.SendDatagram(p)
	if err == nil {
		return nil
	}
	var tooLarge *quic.DatagramTooLargeError
	if !errors.As(err, &tooLarge) || len(p) <= splitAt {
		return err
	}
	id := s.seq.Add(1)
	var buf [splitAt + 5]byte
	binary.BigEndian.PutUint32(buf[1:], id)
	for i, part := range [][]byte{p[:splitAt], p[splitAt:]} {
		buf[0] = byte(i + 1)
		if err := s.stream.SendDatagram(append(buf[:5], part...)); err != nil {
			return err
		}
	}
	return nil
}

type fragment struct {
	id   uint32
	kind byte
	data []byte
	when time.Time
}
type assembler [64]fragment

// One outstanding half per slot. Lost halves expire, collisions evict,
// and neither fragments nor whole packets are ever retransmitted.
func (a *assembler) accept(b []byte, now time.Time) []byte {
	if len(b) == 0 {
		return nil
	}
	if b[0] == 0 {
		if len(b) > maxPacket {
			return nil
		}
		return b
	}
	if len(b) <= 5 || b[0] > 2 ||
		(b[0] == 1 && len(b) != 5+splitAt) ||
		(b[0] == 2 && len(b) > 5+maxPacket-splitAt) {
		return nil
	}
	id := binary.BigEndian.Uint32(b[1:])
	slot := &a[id%uint32(len(a))]
	if slot.kind == 0 || slot.id != id || slot.kind == b[0] || now.Sub(slot.when) > time.Second {
		*slot = fragment{id, b[0], b[5:], now}
		return nil
	}
	first, last := slot.data, b[5:]
	if b[0] == 1 {
		first, last = last, first
	}
	*slot = fragment{}
	return append(first, last...)
}

func receivePackets(ctx context.Context, stream datagrams, extra ports.Set, deliver func(netip.AddrPort, []byte, []byte)) {
	var a assembler
	for ctx.Err() == nil {
		b, err := stream.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		packet := a.accept(b, time.Now())
		if dst, payload, ok := parseGrantedUDP(packet, extra); ok {
			deliver(dst, packet, payload)
		}
	}
}
