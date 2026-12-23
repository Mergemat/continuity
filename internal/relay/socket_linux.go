package relay

import (
	"crypto/tls"
	"net"
	"syscall"
	"unsafe"
)

// Linux uapi/linux/tcp.h. The frozen syscall package omits this on amd64.
const (
	tcpNotSentLowat = 25
	unsentLimit     = 256 << 10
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

// SIOCOUTQNSD in linux/sockios.h returns one signed int. The syscall
// package lacks this ioctl. Missing kernel support leaves writes alone.
func sendQueue(c net.Conn) func() int {
	if t, ok := c.(*tls.Conn); ok {
		c = t.NetConn()
	}
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		return nil
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return nil
	}
	return func() int {
		var n int32
		err := raw.Control(func(fd uintptr) {
			const siocoutqnsd = 0x894b
			if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, siocoutqnsd, uintptr(unsafe.Pointer(&n))); errno != 0 {
				n = 0
			}
		})
		if err != nil {
			return 0
		}
		return int(n)
	}
}
