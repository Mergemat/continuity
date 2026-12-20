package relay

import (
	"net"
	"syscall"
)

// Linux uapi/linux/tcp.h. The frozen syscall package omits this on amd64.
const (
	tcpNotSentLowat = 25
	unsentLimit     = 1
)

// Prefer BBR without changing the host's default congestion control.
func configureSocket(_, _ string, raw syscall.RawConn) error {
	return raw.Control(func(fd uintptr) {
		_ = syscall.SetsockoptString(int(fd), syscall.IPPROTO_TCP, syscall.TCP_CONGESTION, "bbr")
	})
}

type gatewayListener struct{ net.Listener }

// Linux resets TCP_NOTSENT_LOWAT on accept. Apply it to the connected
// socket before TLS. Bound the backlog ahead of interactive HTTP/2 streams
// without shrinking the window for data already in flight.
func (l gatewayListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if tcp, ok := c.(*net.TCPConn); ok {
		if raw, e := tcp.SyscallConn(); e == nil {
			_ = raw.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpNotSentLowat, unsentLimit)
			})
		}
	}
	return c, nil
}
