package relay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/capacity"
	"github.com/Mergemat/continuity/internal/ports"
)

// Device grants a single named TCP service or public egress with optional extra ports.
type Device struct {
	TCPPorts    string `json:"tcp_ports,omitempty"`
	UDPPorts    string `json:"udp_ports,omitempty"`
	Certificate string `json:"certificate"`
	Upstream    string `json:"upstream,omitempty"`
	UDP         bool   `json:"udp,omitempty"`
	Web         bool   `json:"web,omitempty"`
	Limit       int    `json:"limit,omitempty"`
	AutoLimit   bool   `json:"auto_limit,omitempty"`
}

func (d Device) policy() (Policy, error) {
	if d.AutoLimit {
		if d.Limit != 0 {
			return Policy{}, errors.New("choose either auto_limit or a device limit")
		}
		// The shared gateway budget is re-evaluated while the service runs.
		d.Limit = capacity.Max
	}
	if d.Limit == 0 {
		d.Limit = 12
	}
	if d.Limit < 1 || d.Limit > capacity.Max || d.Web == (d.Upstream != "") {
		return Policy{}, errors.New("choose one of upstream or web, with limit 1..1024")
	}
	if !d.Web && (d.TCPPorts != "" || d.UDPPorts != "") || !d.UDP && d.UDPPorts != "" {
		return Policy{}, errors.New("additional ports require web access and the corresponding transport")
	}
	if d.Web {
		extra, err := ports.Parse(d.TCPPorts, d.UDPPorts)
		if err != nil {
			return Policy{}, err
		}
		p := Policy{Web: true, Extra: extra, Limit: d.Limit, Dial: func(ctx context.Context, target string) (exchange.Endpoint, error) {
			return dialAllowedTCP(ctx, target, extra.TCP)
		}}
		if d.UDP {
			p.DialUDP = func(dst netip.AddrPort) (*net.UDPConn, error) { return dialAllowedUDP(dst, extra.UDP) }
		}
		return p, nil
	}
	if d.UDP {
		return Policy{}, errors.New("udp requires web access")
	}
	a, err := netip.ParseAddrPort(d.Upstream)
	if err != nil || a.Port() == 0 || a.Addr().IsUnspecified() || a.Addr().IsMulticast() {
		return Policy{}, errors.New("upstream needs a unicast IP and port")
	}
	return Policy{Dial: func(ctx context.Context, target string) (exchange.Endpoint, error) {
		if target != "" {
			return nil, ErrDenied
		}
		return dialTCP(ctx, d.Upstream)
	}, Limit: d.Limit}, nil
}

func dialTCP(ctx context.Context, address string) (exchange.Endpoint, error) {
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	return conn.(*net.TCPConn), nil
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

func public(ip netip.Addr) bool {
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
func validName(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
func webDial(ctx context.Context, target string) (exchange.Endpoint, error) {
	return dialAllowedTCP(ctx, target, ports.Set{})
}
func dialAllowedTCP(ctx context.Context, target string, extra ports.Set) (exchange.Endpoint, error) {
	host, port, err := net.SplitHostPort(target)
	n, parseErr := strconv.ParseUint(port, 10, 16)
	if err != nil || parseErr != nil || strconv.FormatUint(n, 10) != port || !extra.AllowsTCP(uint16(n)) {
		return nil, ErrDenied
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4In6() {
			return nil, ErrDenied
		}
		ips = []netip.Addr{ip}
	} else {
		if !validName(host) {
			return nil, ErrDenied
		}
		ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
		if err != nil {
			return nil, err
		}
	}
	// Never resolve the name again between validation and connect.
	for _, ip := range ips {
		if !public(ip) {
			return nil, ErrDenied
		}
	}
	for _, ip := range ips {
		try, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		conn, err := dialTCP(try, net.JoinHostPort(ip.Unmap().String(), port))
		cancel()
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.New("destination unavailable")
}
