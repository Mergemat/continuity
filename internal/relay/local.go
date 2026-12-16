package relay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
	"github.com/quic-go/quic-go"
)

// Local TLS is one-way: authenticate the loopback listener to a desktop
// client. It uses a different key from the device's gateway credential.
func localServer(c ClientConfig, addr netip.AddrPort, remote *tls.Config) (*tls.Config, error) {
	if !c.SOCKS || c.LocalIdentity == "" || !addr.Addr().IsLoopback() || addr.Port() == 0 {
		return nil, errors.New("local_identity requires a loopback SOCKS listener")
	}
	cert, err := tls.LoadX509KeyPair(c.LocalIdentity+".pem", c.LocalIdentity+".key")
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	peer, err := x509.ParseCertificate(remote.Certificates[0].Certificate[0])
	if err != nil {
		return nil, err
	}
	if bytes.Equal(leaf.RawSubjectPublicKeyInfo, peer.RawSubjectPublicKeyInfo) {
		return nil, errors.New("use a separate local identity")
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: addr.Addr().String(), Roots: roots}); err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true}
	if c.QueueStart {
		if c.BlocksOnly {
			return nil, errors.New("queue_start requires cursor mode")
		}
		queued := cfg.Clone()
		queued.NextProtos = []string{queueALPN}
		cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if slices.Contains(hello.SupportedProtos, queueALPN) {
				return queued, nil
			}
			return nil, nil
		}
	}
	return cfg, nil
}

// LocalLink contains only the local endpoint and its public certificate pin.
func LocalLink(c ClientConfig) (string, error) {
	addr, err := netip.ParseAddrPort(c.Listen)
	if err != nil {
		return "", err
	}
	if c.Interface == "" {
		return "", errors.New("set interface before using a system tunnel")
	}
	if err := link.BindDevice(new(net.Dialer), c.Interface); err != nil {
		return "", err
	}
	cfg, _, err := identity.Load(c.Identity, []string{c.ServerCertificate}, false)
	if err != nil {
		return "", err
	}
	local, err := localServer(c, addr, cfg)
	if err != nil {
		return "", err
	}
	uri := fmt.Sprintf("localsocks://%s?pcs=%x", addr, sha256.Sum256(local.Certificates[0].Certificate[0]))
	if c.QueueStart {
		uri += "&queue=1"
	}
	return uri, nil
}

func dialUDPLink(ctx context.Context, addr netip.AddrPort, cfg *tls.Config, device string, index int) (*quic.Conn, error) {
	opts := &quic.Config{EnableDatagrams: true, MaxIdleTimeout: udpIdle}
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
