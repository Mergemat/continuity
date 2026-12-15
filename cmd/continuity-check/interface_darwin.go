package main

import (
	"net"
	"syscall"
)

func bindDevice(d *net.Dialer, name string) error {
	dev, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	d.Control = func(network, addr string, raw syscall.RawConn) error {
		level, key := syscall.IPPROTO_IP, syscall.IP_BOUND_IF
		if network == "tcp6" || network == "udp6" {
			level, key = syscall.IPPROTO_IPV6, syscall.IPV6_BOUND_IF
		}
		var setErr error
		if err := raw.Control(func(fd uintptr) { setErr = syscall.SetsockoptInt(int(fd), level, key, dev.Index) }); err != nil {
			return err
		}
		return setErr
	}
	return nil
}
