package relay

import (
	"net"
	"syscall"
)

// Darwin netinet/tcp.h. Go omits TCP_NOTSENT_LOWAT on darwin/amd64.
const tcpNotSentLowat = 0x201

// Leave enough unsent data for a few records without allowing a large
// upload to fill the socket ahead of interactive streams. SO_NWRITE
// would also count bytes waiting for a remote acknowledgement.
const uploadLowWater = 64 << 10

func uploadBacklog(c net.Conn) *backlog {
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		return nil
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return nil
	}
	var enabled bool
	err = raw.Control(func(fd uintptr) {
		if fd < uintptr(len(syscall.FdSet{}.Bits))*32 {
			enabled = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpNotSentLowat, uploadLowWater) == nil
		}
	})
	if err != nil || !enabled {
		return nil
	}
	return newWriteGate(func() bool {
		// A zero timeout samples write readiness. The shared backlog owns
		// the cancellable wait. Never hold the descriptor during a sleep.
		var busy bool
		err := raw.Control(func(fd uintptr) {
			var write syscall.FdSet
			write.Bits[fd/32] |= 1 << (fd % 32)
			busy = syscall.Select(int(fd)+1, nil, &write, nil, &syscall.Timeval{}) == nil && write.Bits[fd/32] == 0
		})
		return err == nil && busy
	})
}
