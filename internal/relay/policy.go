package relay

import (
	"crypto/tls"
	"net/netip"

	"github.com/Mergemat/continuity/internal/ports"
)

func allowed(dst netip.AddrPort, packet, udp bool, grant ports.Grant) bool {
	if !dst.IsValid() || dst.Addr().Is4In6() || !PublicIP(dst.Addr()) || dst.Port() == 0 || dst.Port() == 53 {
		return false
	}
	if packet {
		return udp && grant.UDP.AllowsUDP(dst.Port())
	}
	return grant.TCP.AllowsTCP(dst.Port())
}

// Restrict dynamic destinations to public unicast. Block documentation,
// special-use, transition, translation and shared address ranges too.
var excluded = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}
var v6global = netip.MustParsePrefix("2000::/3")

// PublicIP reports whether an address is public unicast under the relay policy.
func PublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is6() && !v6global.Contains(ip) {
		return false
	}
	for _, p := range excluded {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func hybridProtocol(state *tls.ConnectionState, protocol string) bool {
	return state != nil && len(state.VerifiedChains) > 0 && hybridProtocolTLS13(state, protocol)
}

func hybridProtocolTLS13(state *tls.ConnectionState, protocol string) bool {
	if state == nil || state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != protocol || len(state.PeerCertificates) == 0 {
		return false
	}
	switch state.CurveID {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	}
	return false
}
