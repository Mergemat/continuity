//go:build !linux

package relay

import (
	"net"
	"syscall"
)

type gatewayListener struct{ net.Listener }

func configureSocket(_, _ string, _ syscall.RawConn) error { return nil }

func sendQueue(net.Conn) func() int { return nil }
