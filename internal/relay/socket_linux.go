package relay

import "syscall"

// Prefer the host's BBR on this listener and its accepted sockets only.
// Kernels without it keep the administrator's default congestion control.
func configureSocket(_, _ string, raw syscall.RawConn) error {
	return raw.Control(func(fd uintptr) {
		_ = syscall.SetsockoptString(int(fd), syscall.IPPROTO_TCP, syscall.TCP_CONGESTION, "bbr")
	})
}
