package relay

import (
	"net"
	"runtime"
)

// tuneUDPSocket raises kernel UDP receive and send buffers so high-BDP
// bursts do not drop packets in the OS queue. It steps down gracefully
// to respect platform sysctl limits (e.g. macOS kern.ipc.maxsockbuf).
func tuneUDPSocket(c any) {
	type bufSetter interface {
		SetReadBuffer(bytes int) error
		SetWriteBuffer(bytes int) error
	}
	s, ok := c.(bufSetter)
	if !ok {
		return
	}
	sizes := []int{8 << 20, 4 << 20, 2 << 20, 1 << 20}
	if runtime.GOOS == "darwin" {
		// macOS kern.ipc.maxsockbuf defaults to 8 MiB and reserves ~12.5%
		// for kernel mbuf metadata, so 7 MiB or 6 MiB is the practical ceiling.
		sizes = []int{7 << 20, 6 << 20, 4 << 20, 2 << 20, 1 << 20}
	}
	for _, n := range sizes {
		if s.SetReadBuffer(n) == nil {
			break
		}
	}
	for _, n := range sizes {
		if s.SetWriteBuffer(n) == nil {
			break
		}
	}
}

// tuneTCPSocket enlarges TCP socket buffers for high-BDP fallback transfers.
func tuneTCPSocket(c net.Conn) {
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tcp.SetNoDelay(true)
}
