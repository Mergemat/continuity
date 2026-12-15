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
func socksRequest(c net.Conn) (string, error) {
	if err := c.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		return "", err
	}
	var head [4]byte
	if _, err := io.ReadFull(c, head[:2]); err != nil {
		return "", err
	}
	if head[0] != 5 {
		return "", ErrDenied
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", err
	}
	if !bytes.Contains(methods, []byte{0}) {
		c.Write([]byte{5, 255})
		return "", ErrDenied
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return "", err
	}
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return "", err
	}
	if head[0] != 5 || head[1] != 1 || head[2] != 0 {
		socksReply(c, 7)
		return "", ErrDenied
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
			return "", err
		}
		ip, _ := netip.AddrFromSlice(raw)
		if !public(ip) {
			socksReply(c, 2)
			return "", ErrDenied
		}
		host = ip.String()
	case 3:
		if _, err := io.ReadFull(c, head[:1]); err != nil {
			return "", err
		}
		name := make([]byte, head[0])
		if _, err := io.ReadFull(c, name); err != nil {
			return "", err
		}
		host = string(name)
		if !validName(host) {
			socksReply(c, 2)
			return "", ErrDenied
		}
	default:
		socksReply(c, 8)
		return "", ErrDenied
	}
	if _, err := io.ReadFull(c, head[:2]); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(head[:2])
	if port != 80 && port != 443 {
		socksReply(c, 2)
		return "", ErrDenied
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), c.SetDeadline(time.Time{})
}

func socksReply(c net.Conn, code byte) error {
	_, err := c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}
