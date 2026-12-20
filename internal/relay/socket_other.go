//go:build !linux

package relay

import "syscall"

func configureSocket(_, _ string, _ syscall.RawConn) error { return nil }
