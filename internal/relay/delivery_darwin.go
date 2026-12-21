package relay

import (
	"net"
	"syscall"
	"unsafe"
)

// Darwin netinet/tcp.h, tcp_connection_info through tcpi_rxoutoforderbytes.
// Read the connection counters only after a slow transfer on a new path.
type deliveryInfo struct {
	_         [11]uint64
	received  uint64
	reordered uint64
	_         uint64
}

func (d deliveryInfo) impaired() bool {
	return d.received >= 128<<10 && d.reordered > d.received/2
}

func observeDelivery(c net.Conn) func() bool {
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		return nil
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return nil
	}
	return func() bool {
		d, ok := readDelivery(raw)
		return ok && d.impaired()
	}
}

func readDelivery(raw syscall.RawConn) (deliveryInfo, bool) {
	const tcpConnectionInfo = 0x106
	var d deliveryInfo
	var ok bool
	err := raw.Control(func(fd uintptr) {
		size := uint32(unsafe.Sizeof(d))
		_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_TCP, tcpConnectionInfo, uintptr(unsafe.Pointer(&d)), uintptr(unsafe.Pointer(&size)), 0)
		ok = errno == 0 && uintptr(size) >= unsafe.Offsetof(d.reordered)+unsafe.Sizeof(d.reordered)
	})
	return d, err == nil && ok
}
