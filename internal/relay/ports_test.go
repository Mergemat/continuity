package relay

import (
	"errors"
	"net/netip"
	"testing"
)

func TestPortPolicy(t *testing.T) {
	for _, d := range []Device{{Web: true, UDPPorts: "3478"}, {Upstream: "127.0.0.1:80", TCPPorts: "22"}, {Web: true, TCPPorts: "53"}, {Web: true, UDP: true, UDPPorts: "0"}} {
		if _, err := d.policy(); err == nil {
			t.Fatal("invalid grants", d)
		}
	}
	d := Device{Web: true, UDP: true, TCPPorts: "22,8443", UDPPorts: "3478-3481"}
	p, err := d.policy()
	if err != nil {
		t.Fatal(err)
	}
	n := &Native{config: ClientConfig{UDP: true}}
	if n.Allow(netip.MustParseAddrPort("1.1.1.1:22"), false) {
		t.Fatal("allowed before confirmation")
	}
	n.grant.Store(&p.Extra)
	for _, text := range []string{"127.0.0.1:22", "[::1]:22", "[::ffff:1.1.1.1]:22", "10.0.0.1:8443", "1.1.1.1:23", "1.1.1.1:3478", "1.1.1.1:53", "1.1.1.1:0"} {
		if n.Allow(netip.MustParseAddrPort(text), false) {
			t.Fatal("client approved", text)
		}
		if _, err := p.Dial(t.Context(), text); !errors.Is(err, ErrDenied) {
			t.Fatal("gateway approved", text, err)
		}
	}
	for _, text := range []string{"127.0.0.1:3478", "10.0.0.1:3478", "[::1]:3478", "1.1.1.1:3477", "1.1.1.1:3482", "1.1.1.1:22", "1.1.1.1:53"} {
		dst := netip.MustParseAddrPort(text)
		if n.Allow(dst, true) {
			t.Fatal("client approved", text)
		}
		if _, err := p.DialUDP(dst); !errors.Is(err, ErrDenied) {
			t.Fatal("gateway approved", text, err)
		}
		if _, _, ok := parseGrantedUDP(append(udpHeader(nil, dst), 1), p.Extra.UDP); ok {
			t.Fatal("decoder approved", text)
		}
	}
	dst := netip.MustParseAddrPort("1.1.1.1:3479")
	data := append(udpHeader(nil, dst), 1)
	if _, _, ok := parseUDP(data); ok {
		t.Fatal("legacy decoder widened")
	}
	if _, _, ok := parseGrantedUDP(data, p.Extra.UDP); !ok {
		t.Fatal("authorized UDP dropped")
	}
}
