//go:build !linux || android

package relay

import "net"

func enableUDPMetadata(*net.UDPConn) udpMetadata { return udpMetadata{} }

func (*udpMetadata) read(c *net.UDPConn, b []byte) (int, udpReadSample, error) {
	n, err := c.Read(b)
	return n, udpReadSample{}, err
}
