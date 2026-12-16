// Package flowbridge receives already-routed sockets from the managed parent.
// It never opens a listener or dials a destination on its own.
package flowbridge

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
)

// Handler is implemented by relay.Native and shares its destination policy.
type Handler interface {
	Allow(netip.AddrPort, bool) bool
	TCP(context.Context, net.Conn, netip.AddrPort)
	UDP(context.Context, net.Conn, netip.AddrPort)
}

// [version, IP protocol, big-endian port, raw IPv4 or IPv6 address].
// DNS belongs to the parent's resolver and never enters the flow channel.
func destination(b []byte) (netip.AddrPort, bool, bool) {
	if (len(b) != 8 && len(b) != 20) || b[0] != 1 || (b[1] != 6 && b[1] != 17) {
		return netip.AddrPort{}, false, false
	}
	port := binary.BigEndian.Uint16(b[2:4])
	ip, ok := netip.AddrFromSlice(b[4:])
	if !ok || !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" || port == 0 || port == 53 {
		return netip.AddrPort{}, false, false
	}
	return netip.AddrPortFrom(ip, port), b[1] == 17, true
}
