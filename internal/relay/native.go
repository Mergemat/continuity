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

	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/ports"
)

const udpIdle = 90 * time.Second

type NativeConfig struct {
	Identity          string `json:"identity"`
	ServerCertificate string `json:"server_certificate"`
	Remote            string `json:"remote"`
	AlternateRemote   string `json:"alternate_remote,omitempty"`
	Interface         string `json:"interface"`
	CoverSNI          string `json:"cover_sni,omitempty"`
	Extended          bool   `json:"extended_ports,omitempty"`
	UDP               bool   `json:"udp,omitempty"`
	Limit             int    `json:"limit,omitempty"`
	Stats             bool   `json:"stats,omitempty"`
}

type Native struct {
	flow       *flowClient
	config     NativeConfig
	tls        *tls.Config
	gatewayPin identity.Pin
	grant      atomic.Pointer[ports.Grant]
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
	cfg, pins, err := identity.Load(c.Identity, []string{c.ServerCertificate}, false)
	if err != nil {
		return nil, err
	}
	return newFlowNative(ctx, c, cfg, pins[0], index)
}

func (n *Native) Close() { n.flow.close() }

func (n *Native) Check(ctx context.Context) error { _, err := n.acquireFlow(ctx, true); return err }

func (n *Native) Allow(dst netip.AddrPort, udp bool) bool {
	grant := n.grant.Load()
	return grant != nil && allowed(dst, udp, n.config.UDP, *grant)
}

func (n *Native) TCP(ctx context.Context, c net.Conn, dst netip.AddrPort) {
	if !n.Allow(dst, false) {
		return
	}

	if stream, ok := c.(localConn); ok {
		n.forwardFlow(ctx, idleTCP{stream}, dst, false)
	}
}

func (n *Native) UDP(ctx context.Context, c net.Conn, dst netip.AddrPort) {
	if !n.Allow(dst, true) {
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
