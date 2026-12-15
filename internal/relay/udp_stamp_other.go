//go:build !linux || android

package relay

import (
	"net"
	"time"
)

func enableUDPAge(*net.UDPConn) bool { return false }

func readUDPAge(c *net.UDPConn, b []byte) (n int, age time.Duration, ok bool, err error) {
	n, err = c.Read(b)
	return n, 0, false, err
}
