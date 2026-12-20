package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/Mergemat/continuity/internal/capacity"
	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
	"github.com/Mergemat/continuity/internal/ports"
	"github.com/quic-go/quic-go"
)

const udpIdle = 90 * time.Second

// Share connection credit across concurrent OPENs. Four KiB per slot
// covers the early payload, request headers and room for a stalled peer.
// QUIC allocates stream buffers as data arrives.
const initialWindow = capacity.Max * (4 << 10)

type NativeConfig struct {
	Identity          string `json:"identity"`
	ServerCertificate string `json:"server_certificate"`
	Remote            string `json:"remote"`
	AlternateRemote   string `json:"alternate_remote,omitempty"`
	Interface         string `json:"interface"`
	Extended          bool   `json:"extended_ports,omitempty"`
	UDP               bool   `json:"udp,omitempty"`
	DNSLinkLocal      bool   `json:"dns_link_local,omitempty"`
	DNSHTTPSIP        string `json:"dns_https_ip,omitempty"`
	Limit             int    `json:"limit,omitempty"`
	Stats             bool   `json:"stats,omitempty"`
}

type Native struct {
	flow   *flowClient
	config NativeConfig
	tls    *tls.Config
	grant  atomic.Pointer[ports.Grant]
	dns    *resolver
}

func gatewayAddresses(primary, alternate string) ([]netip.AddrPort, error) {
	parse := func(v string) (netip.AddrPort, error) {
		a, err := netip.ParseAddrPort(v)
		ip := a.Addr()
		if err != nil || a.Port() == 0 || ip.Zone() != "" || ip.Is4In6() || ip.IsUnspecified() || ip.IsMulticast() {
			return netip.AddrPort{}, errors.New("gateway needs a unicast IP and port")
		}
		return a, nil
	}
	a, err := parse(primary)
	if err != nil {
		return nil, err
	}
	if alternate == "" {
		return []netip.AddrPort{a}, nil
	}
	b, err := parse(alternate)
	if err != nil || a.Addr().Is4() == b.Addr().Is4() || a.Port() != b.Port() {
		return nil, errors.New("alternate gateway must use the other address family on the same port")
	}
	return []netip.AddrPort{a, b}, nil
}

func NewNative(ctx context.Context, c NativeConfig) (*Native, error) {
	var index int
	if c.Interface != "" {
		dev, err := net.InterfaceByName(c.Interface)
		if err != nil {
			return nil, err
		}
		index = dev.Index
	}
	cfg, _, err := identity.Load(c.Identity, []string{c.ServerCertificate}, false)
	if err != nil {
		return nil, err
	}
	n, err := newFlowNative(ctx, c, cfg, index)
	if err != nil {
		return nil, err
	}
	if err := n.setupDNS(ctx, c.DNSHTTPSIP); err != nil {
		n.Close()
		return nil, err
	}
	return n, nil
}

func (n *Native) Close() {
	if n.dns != nil {
		n.dns.close()
	}
	n.flow.close()
}

func (n *Native) Check(ctx context.Context) error { _, err := n.acquireFlow(ctx, true); return err }
func (n *Native) Allow(dst netip.AddrPort, udp bool) bool {
	if n.dns != nil && (dst == dns4 || dst == dns6 || n.config.DNSLinkLocal && dst == linkDNS4) {
		return true
	}
	grant := n.grant.Load()
	return grant != nil && allowed(dst, udp, n.config.UDP, *grant)
}

func (n *Native) TCP(ctx context.Context, c net.Conn, dst netip.AddrPort) {
	if !n.Allow(dst, false) {
		return
	}
	if dst.Port() == 53 {
		n.dns.serve(ctx, c, false)
		return
	}
	if stream, ok := c.(localConn); ok {
		n.forwardFlow(ctx, idleTCP{stream}, dst, false)
	}
}

func (n *Native) UDPDiagnosticsEnabled() bool { return n.config.Stats }

func (n *Native) UDP(ctx context.Context, c net.Conn, dst netip.AddrPort) {
	if !n.Allow(dst, true) {
		return
	}
	if dst.Port() == 53 {
		n.dns.serve(ctx, c, true)
		return
	}
	n.forwardFlow(ctx, idleDatagram{c}, dst, true)
}

func (n *Native) installGrant(g ports.Grant) error {
	if !n.grant.CompareAndSwap(nil, &g) {
		old := n.grant.Load()
		if old.TCP.String() != g.TCP.String() || old.UDP.String() != g.UDP.String() {
			return errors.New("gateway changed the port grant")
		}
	}
	return nil
}

func (n *Native) installPortHeaders(h http.Header) error {
	t, u := h.Get("Continuity-TCP-Ports"), h.Get("Continuity-UDP-Ports")
	if !headerIs(h, "Continuity-TCP-Ports", t) || !headerIs(h, "Continuity-UDP-Ports", u) ||
		n.config.Extended != (t != "" || u != "") || (!n.config.UDP && u != "") {
		return ErrDenied
	}
	g, err := ports.Parse(t, u)
	if err != nil {
		return err
	}
	return n.installGrant(g)
}

type localConn interface {
	net.Conn
	CloseWrite() error
}

type idleTCP struct{ localConn }

func (c idleTCP) Read(b []byte) (int, error) {
	c.SetReadDeadline(time.Now().Add(4 * time.Minute))
	return c.localConn.Read(b)
}

func (c idleTCP) Write(b []byte) (int, error) {
	c.SetDeadline(time.Now().Add(4 * time.Minute))
	return c.localConn.Write(b)
}

type idleDatagram struct{ net.Conn }

func (c idleDatagram) Read(b []byte) (int, error) {
	c.SetReadDeadline(time.Now().Add(udpIdle))
	return c.Conn.Read(b)
}

func (c idleDatagram) Write(b []byte) (int, error) {
	c.SetReadDeadline(time.Now().Add(udpIdle))
	c.SetWriteDeadline(time.Now().Add(time.Second))
	return c.Conn.Write(b)
}

func dialUDPLink(ctx context.Context, addr netip.AddrPort, cfg *tls.Config, device string, index int) (*quic.Conn, error) {
	opts := &quic.Config{EnableDatagrams: true, MaxIdleTimeout: udpIdle, InitialConnectionReceiveWindow: initialWindow, MaxIncomingStreams: -1}
	d := new(net.Dialer)
	if device != "" {
		if err := link.BindDeviceIndex(d, device, index); err != nil {
			return nil, err
		}
	}
	// A dual-stack wildcard can reuse an active IPv4 loopback port
	// on Darwin and misdirect replies. Bind the destination family.
	network, bind := "udp4", "0.0.0.0:0"
	if addr.Addr().Unmap().Is6() {
		network, bind = "udp6", "[::]:0"
	}
	lc := net.ListenConfig{Control: d.Control}
	pc, err := lc.ListenPacket(ctx, network, bind)
	if err != nil {
		return nil, err
	}
	conn, err := quic.Dial(ctx, pc, net.UDPAddrFromAddrPort(addr), cfg, opts)
	if err != nil {
		pc.Close()
		return nil, err
	}
	context.AfterFunc(conn.Context(), func() { pc.Close() })
	return conn, nil
}
