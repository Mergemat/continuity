package relay

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// Only accepted on a loopback listener. Read exactly the request so that
// a client's pipelined application bytes remain buffered in the socket.
func socksRequest(c net.Conn, allowUDP bool) (string, netip.AddrPort, error) {
	var udp netip.AddrPort
	if err := c.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		return "", udp, err
	}
	var head [4]byte
	if _, err := io.ReadFull(c, head[:2]); err != nil {
		return "", udp, err
	}
	if head[0] != 5 {
		return "", udp, ErrDenied
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", udp, err
	}
	if !bytes.Contains(methods, []byte{0}) {
		c.Write([]byte{5, 255})
		return "", udp, ErrDenied
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return "", udp, err
	}
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return "", udp, err
	}
	associate := allowUDP && head[1] == 3
	if head[0] != 5 || (head[1] != 1 && !associate) || head[2] != 0 {
		socksReply(c, 7)
		return "", udp, ErrDenied
	}
	var host string
	switch head[3] {
	case 1, 4:
		size := 4
		if head[3] == 4 {
			size = 16
		}
		raw := make([]byte, size)
		if _, err := io.ReadFull(c, raw); err != nil {
			return "", udp, err
		}
		ip, _ := netip.AddrFromSlice(raw)
		if associate {
			if _, err := io.ReadFull(c, head[:2]); err != nil {
				return "", udp, err
			}
			remote, ok := c.RemoteAddr().(*net.TCPAddr)
			if !ok || !remote.IP.IsLoopback() {
				socksReply(c, 2)
				return "", udp, ErrDenied
			}
			peer := remote.AddrPort().Addr().Unmap()
			if !ip.IsUnspecified() && ip.Unmap() != peer {
				socksReply(c, 2)
				return "", udp, ErrDenied
			}
			udp = netip.AddrPortFrom(peer, binary.BigEndian.Uint16(head[:2]))
			return "", udp, c.SetDeadline(time.Time{})
		}
		if !public(ip) {
			socksReply(c, 2)
			return "", udp, ErrDenied
		}
		host = ip.String()
	case 3:
		if associate {
			socksReply(c, 8)
			return "", udp, ErrDenied
		}
		if _, err := io.ReadFull(c, head[:1]); err != nil {
			return "", udp, err
		}
		name := make([]byte, head[0])
		if _, err := io.ReadFull(c, name); err != nil {
			return "", udp, err
		}
		host = string(name)
		if !validName(host) {
			socksReply(c, 2)
			return "", udp, ErrDenied
		}
	default:
		socksReply(c, 8)
		return "", udp, ErrDenied
	}
	if _, err := io.ReadFull(c, head[:2]); err != nil {
		return "", udp, err
	}
	port := binary.BigEndian.Uint16(head[:2])
	if port != 80 && port != 443 {
		socksReply(c, 2)
		return "", udp, ErrDenied
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), udp, c.SetDeadline(time.Time{})
}

func socksReply(c net.Conn, code byte) error {
	_, err := c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}
