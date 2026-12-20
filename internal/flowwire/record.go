// Package flowwire implements Flow/2. Each bidirectional stream
// owns its own destination and FIN.
// There is no end-to-end packet counter, cross-stream ordering or replay log.
package flowwire

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
)

const (
	Header     = 4
	MaxWire    = 16375
	MaxPayload = MaxWire - Header
	MaxPacket  = 2048
)

// ErrFIN is the explicit server half-close. A bare EOF is not a FIN.
var ErrFIN = errors.New("stream FIN")
var ErrRecord = errors.New("invalid flow record")

// OPEN is always the same size for IPv4 and IPv6. The address family
// is explicit, so an IPv4-mapped IPv6 literal cannot change policy.
func Open(dst netip.AddrPort, udp bool) ([20]byte, error) {
	var b [20]byte
	if !dst.IsValid() || dst.Addr().Is4In6() || dst.Addr().Zone() != "" || dst.Port() == 0 {
		return b, ErrRecord
	}
	b[0] = 1
	if udp {
		b[1] = 1
	}
	if dst.Addr().Is6() {
		b[1] |= 2
	}
	binary.BigEndian.PutUint16(b[2:4], dst.Port())
	copy(b[4:], dst.Addr().AsSlice())
	return b, nil
}

func Destination(b []byte) (netip.AddrPort, bool, error) {
	if len(b) != 20 || b[0] != 1 || b[1] > 3 || binary.BigEndian.Uint16(b[2:4]) == 0 {
		return netip.AddrPort{}, false, ErrRecord
	}
	ip := netip.AddrFrom16([16]byte(b[4:]))
	if b[1]&2 == 0 {
		if [12]byte(b[8:]) != [12]byte{} {
			return netip.AddrPort{}, false, ErrRecord
		}
		ip = netip.AddrFrom4([4]byte(b[4:8]))
	}
	if ip.Is4In6() {
		return netip.AddrPort{}, false, ErrRecord
	}
	return netip.AddrPortFrom(ip, binary.BigEndian.Uint16(b[2:])), b[1]&1 != 0, nil
}

// Seal adds cover inside the authenticated channel. The caller owns b
// and specifies the permitted total length, including the header.
func Seal(b []byte, n, total int) ([]byte, error) {
	if n <= 0 || n > MaxPayload || total < n+Header || total > MaxWire || total > len(b) {
		return nil, ErrRecord
	}
	binary.BigEndian.PutUint16(b, uint16(total))
	binary.BigEndian.PutUint16(b[2:], uint16(n))
	clear(b[Header+n : total])
	return b[:total], nil
}

func Decode(b []byte, limit int) ([]byte, error) {
	if len(b) < Header || len(b) > MaxWire || int(binary.BigEndian.Uint16(b)) != len(b) {
		return nil, ErrRecord
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if n == 0 || n > limit || n+Header > len(b) {
		return nil, ErrRecord
	}
	return b[Header : Header+n], nil
}

func recordSize(header []byte) (int, error) {
	n := int(binary.BigEndian.Uint16(header))
	if n == Header && binary.BigEndian.Uint16(header[2:]) == 0 {
		return 0, ErrFIN
	}
	if n <= Header || n > MaxWire {
		return 0, ErrRecord
	}
	return n, nil
}

// Read consumes exactly one record, leaving any following data in r.
// The gateway uses it to read OPEN before admitting the stream.
func Read(r io.Reader, buf []byte, limit int) ([]byte, error) {
	if len(buf) < Header {
		return nil, io.ErrShortBuffer
	}
	if _, err := io.ReadFull(r, buf[:Header]); err != nil {
		return nil, err
	}
	n, err := recordSize(buf)
	if err != nil {
		return nil, err
	}
	if n > len(buf) {
		return nil, ErrRecord
	}
	if _, err := io.ReadFull(r, buf[Header:n]); err != nil {
		if err == io.EOF {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return Decode(buf[:n], limit)
}

// WriteFIN ends only the response direction of a TCP flow.
func WriteFIN(w io.Writer) error {
	n, err := w.Write([]byte{0, Header, 0, 0})
	if err == nil && n != Header {
		return io.ErrShortWrite
	}
	return err
}
