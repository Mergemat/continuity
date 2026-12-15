package relay

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"continuity.local/continuity/internal/identity"
	"continuity.local/continuity/internal/link"
)

// Native consumes connections created by the packet stack. There is no
// listener, user-supplied executable or direct-dial fallback.
type NativeConfig struct {
	ClientConfig
	DNSLinkLocal bool   `json:"dns_link_local,omitempty"`
	DNSHTTPSIP   string `json:"dns_https_ip,omitempty"`
}

type Native struct {
	dns     *resolver
	linkDNS bool
	config  ClientConfig
	tls     *tls.Config
	pool    *link.Pool
}

func NewNative(ctx context.Context, config NativeConfig) (*Native, error) {
	c := config.ClientConfig
	if c.Listen != "" || c.LocalIdentity != "" || c.SOCKS || c.Interface == "" || c.BlocksOnly || c.SlowDownloadKbps < 0 || c.SlowDownloadKbps > 1000000 {
		return nil, errors.New("packet mode requires a bound uplink and no local listener or block mode")
	}
	cfg, _, err := identity.Load(c.Identity, []string{c.ServerCertificate}, false)
	if err != nil {
		return nil, err
	}
	d := new(net.Dialer)
	if err = link.BindDevice(d, c.Interface); err != nil {
		return nil, err
	}
	pool, err := link.NewPool(ctx, cfg, d, c.Remote, c.Remote, c.AlternateRemote)
	if err != nil {
		return nil, err
	}
	n := &Native{linkDNS: config.DNSLinkLocal, config: c, tls: cfg, pool: pool}
	if err := n.setupDNS(ctx, config.DNSHTTPSIP); err != nil {
		pool.Close()
		return nil, err
	}
	return n, nil
}
func (n *Native) Close() {
	if n.dns != nil {
		n.dns.close()
	}
	n.pool.Close()
}

func (n *Native) Allow(dst netip.AddrPort, udp bool) bool {
	if n.dns != nil && (dst == dns4 || dst == dns6 || n.linkDNS && dst == linkDNS4) {
		return true
	}
	if !dst.IsValid() || !public(dst.Addr()) || dst.Addr().Is4In6() {
		return false
	}
	if udp {
		return n.config.UDP && dst.Port() == 443
	}
	return dst.Port() == 443 || dst.Port() == 80
}

func (n *Native) TCP(ctx context.Context, conn net.Conn, dst netip.AddrPort) {
	stream, ok := conn.(localConn)
	if !ok || !n.Allow(dst, false) {
		return
	}
	if dst.Port() == 53 {
		n.dns.serve(ctx, conn, false)
		return
	}
	c := n.pool.Client(12 * time.Second)
	c.Stall = 4 * time.Second
	c.SlowDownloadKbps = n.config.SlowDownloadKbps
	start := time.Now()
	var data []byte
	var err error
	if _, warm := c.StartPath(); warm && n.config.QueueStart && dst.Port() == 443 {
		data, err = prefix(conn)
		if err != nil {
			return
		}
	}
	if len(data) > 0 {
		err = c.ConnectPrefix(ctx, idleTCP{stream}, dst.String(), data)
	} else {
		err = c.Connect(ctx, idleTCP{stream}, dst.String(), nil)
	}
	if n.config.Stats {
		stats := n.pool.Stats(c)
		stats["durationMs"] = time.Since(start).Milliseconds()
		stats["ok"] = err == nil
		json.NewEncoder(os.Stderr).Encode(stats)
	}
}

func (n *Native) UDP(parent context.Context, conn net.Conn, dst netip.AddrPort) {
	if !n.Allow(dst, true) {
		return
	}
	if dst.Port() == 53 {
		n.dns.serve(parent, conn, true)
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	cfg := n.config
	c := &udpClient{receive: func(src netip.AddrPort, b []byte) error {
		if src != dst {
			return ErrDenied
		}
		conn.SetWriteDeadline(time.Now().Add(time.Second))
		_, err := conn.Write(b)
		return err
	}}
	session := udpStats{started: time.Now()}
	if cfg.Stats {
		defer session.log(c)
	}
	l, err := session.open(ctx, n.tls, cfg)
	if err != nil {
		return
	}
	session.established = true
	var readers sync.WaitGroup
	session.resumes, session.stalls, session.alternate = c.maintain(ctx, n.tls, cfg, l, session.alternate, func() {
		readers.Go(func() {
			defer cancel()
			var buf [maxPacket + 1]byte
			head := udpHeader(buf[:0], dst)
			for ctx.Err() == nil {
				conn.SetReadDeadline(time.Now().Add(udpIdle))
				size, err := conn.Read(buf[len(head):])
				if err != nil {
					return
				}
				if size == 0 || size > maxPayload {
					c.dropped.Add(1)
					continue
				}
				link := c.current.Load()
				if link == nil {
					c.dropped.Add(1)
					continue
				}
				if link.sender.send(buf[:len(head)+size]) != nil {
					c.dropped.Add(1)
					link.fail()
					continue
				}
				c.sent.Add(1)
			}
		})
	})
	cancel()
	conn.Close()
	readers.Wait()
}

func (n *Native) Check(ctx context.Context) error { return n.pool.CheckPacket(ctx, n.config.UDP) }
