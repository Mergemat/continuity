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
	"sync/atomic"
	"time"

	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
	"github.com/Mergemat/continuity/internal/ports"
)

// Native consumes connections created by the packet stack. There is no
// listener, user-supplied executable or direct-dial fallback.
type NativeConfig struct {
	ClientConfig
	Session      bool   `json:"session,omitempty"`
	Managed      bool   `json:"-"`
	UDPStream    bool   `json:"udp_stream,omitempty"`
	UDPRetry     bool   `json:"udp_retry,omitempty"`
	UDPRepair    bool   `json:"udp_repair,omitempty"`
	Extended     bool   `json:"extended_ports,omitempty"`
	DNSLinkLocal bool   `json:"dns_link_local,omitempty"`
	DNSHTTPSIP   string `json:"dns_https_ip,omitempty"`
}

type Native struct {
	managed  bool
	udp      *udpPool
	extended bool
	grant    atomic.Pointer[ports.Grant]
	dns      *resolver
	linkDNS  bool
	config   ClientConfig
	tls      *tls.Config
	pool     *link.Pool
	session  *sessionClient
	dnsIP    string
	uplink   atomic.Pointer[exchange.Uplink]
	next     func() *exchange.Uplink
	retire   context.CancelFunc
	retired  chan struct{}
}

func NewNative(ctx context.Context, config NativeConfig) (*Native, error) {
	c := config.ClientConfig
	if config.Session && (config.UDPRepair || config.UDPRetry || c.QueueStart || c.SlowDownloadKbps != 0) {
		return nil, errors.New("session cannot use path racing, queued starts or UDP repair or retry")
	}
	if config.UDPRetry && (!c.UDP || config.UDPRepair || config.UDPStream) {
		return nil, errors.New("UDP retry requires UDP without stream or repair")
	}
	if config.UDPStream && (!c.UDP || config.UDPRepair) {
		return nil, errors.New("UDP stream requires UDP without repair")
	}
	if config.UDPRepair && !c.UDP {
		return nil, errors.New("UDP repair requires UDP")
	}
	if c.Listen != "" || c.LocalIdentity != "" || c.SOCKS || c.Interface == "" || c.BlocksOnly || c.SlowDownloadKbps < 0 || c.SlowDownloadKbps > 1000000 {
		return nil, errors.New("packet mode requires a bound uplink and no local listener or block mode")
	}
	cfg, _, err := identity.Load(c.Identity, []string{c.ServerCertificate}, false)
	if err != nil {
		return nil, err
	}
	// Keep initial packet reconnects on the same numeric interface as
	// the link sockets, just as Prepare does for later uplinks.
	index := 0
	if config.Managed && config.UDPStream {
		dev, err := net.InterfaceByName(c.Interface)
		if err != nil {
			return nil, err
		}
		index = dev.Index
	}
	n, err := openNative(ctx, config, cfg, index)
	if err != nil {
		return nil, err
	}
	if err := n.setupDNS(ctx, config.DNSHTTPSIP); err != nil {
		n.Close()
		return nil, err
	}
	return n, nil
}

// A prepared successor inherits the in-memory identity, trust pins and
// policy. It never reopens paths supplied by a control message.
func openNative(ctx context.Context, config NativeConfig, cfg *tls.Config, index int) (*Native, error) {
	c := config.ClientConfig
	d := new(net.Dialer)
	if err := link.BindDeviceIndex(d, c.Interface, index); err != nil {
		return nil, err
	}
	if config.Session {
		client, err := newSessionClient(ctx, d, cfg, c)
		if err != nil {
			return nil, err
		}
		return &Native{session: client, managed: config.Managed, extended: config.Extended, linkDNS: config.DNSLinkLocal, config: c, tls: cfg, dnsIP: config.DNSHTTPSIP}, nil
	}
	pool, err := link.NewPool(ctx, cfg, d, c.Remote, c.Remote, c.AlternateRemote)
	if err != nil {
		return nil, err
	}
	n := &Native{managed: config.Managed, extended: config.Extended, linkDNS: config.DNSLinkLocal, config: c, tls: cfg, pool: pool, dnsIP: config.DNSHTTPSIP}
	if c.UDP {
		n.udp = newUDPPool(ctx, cfg, c.Interface)
		n.udp.index = index
		n.udp.repair = config.UDPRepair
		n.udp.retry = config.UDPRetry
		n.udp.ordered = config.UDPStream
		if config.UDPStream {
			n.udp.pinned = pool
		}
	}
	return n, nil
}
func (n *Native) Close() {
	if n.dns != nil {
		n.dns.close()
	}
	n.closeUplink()
}

// A retired uplink no longer owns the session's resolver.
func (n *Native) closeUplink() {
	if n.retire != nil {
		n.retire()
	}
	if n.udp != nil {
		n.udp.close()
	}
	if n.session != nil {
		n.session.close()
		return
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
		return n.config.UDP && n.ports().UDP.AllowsUDP(dst.Port())
	}
	return n.ports().TCP.AllowsTCP(dst.Port())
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
	if n.session != nil {
		n.forward(ctx, idleTCP{stream}, dst, false)
		return
	}
	c := n.pool.Client(12 * time.Second)
	if n.next != nil {
		c.FollowUplink(n.next, n.retired)
	}
	c.TraceDownload = n.config.Stats
	c.Stall = 4 * time.Second
	c.HedgeFrames = true
	c.PreferH2 = n.managed
	c.SlowDownloadKbps = n.config.SlowDownloadKbps
	start := time.Now()
	var data []byte
	var err error
	// Managed sockets already acknowledged the local flow. Only use a
	// start negotiated on this device, and never wait for a full write.
	loan := n.managed && n.udp != nil && n.udp.ordered && dst.Port() == 443 && n.udp.canLend()
	if _, warm := c.StartPath(); (warm || loan) && (n.config.QueueStart || n.managed) && dst.Port() == 443 {
		if n.config.QueueStart {
			data, err = prefix(conn)
		} else {
			data, err = readPrefix(conn, 2*time.Millisecond)
		}
		if err != nil {
			return
		}
	}
	if len(data) > 0 && loan {
		if done := n.udp.lend(c); done != nil {
			defer done()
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

// UDPDiagnosticsEnabled lets the packet stack bypass receive timing
// entirely when this core is running without flow reports.
func (n *Native) UDPDiagnosticsEnabled() bool { return n.config.Stats }

func (n *Native) UDP(parent context.Context, conn net.Conn, dst netip.AddrPort) {
	if !n.Allow(dst, true) {
		return
	}
	if dst.Port() == 53 {
		n.dns.serve(parent, conn, true)
		return
	}
	if n.session != nil {
		n.forward(parent, idleDatagram{conn}, dst, true)
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	cfg := n.config
	c := &udpClient{pool: n.udp, extra: n.ports().UDP, receive: func(src netip.AddrPort, b []byte) error {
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
		defer session.ingress.sample(conn)
	}
	l, err := session.open(ctx, n.tls, cfg, n.udp)
	if err != nil {
		return
	}
	session.established = true
	var readers sync.WaitGroup
	session.resumes, session.stalls, session.alternate = c.maintain(ctx, cfg, l, func() {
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
				if cfg.Stats {
					session.ingress.reads++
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
				var start time.Time
				if cfg.Stats {
					start = time.Now()
				}
				sendErr := link.sender.send(buf[:len(head)+size])
				if cfg.Stats {
					session.ingress.observe(time.Since(start))
				}
				if sendErr != nil {
					c.dropped.Add(1)
					link.fail()
					continue
				}
				c.noteSent(link)
			}
		})
	})
	cancel()
	conn.Close()
	readers.Wait()
}

func (n *Native) ports() ports.Grant {
	if grant := n.grant.Load(); grant != nil {
		return *grant
	}
	return ports.Grant{}
}
func (n *Native) installGrant(g ports.Grant) error {
	if !n.grant.CompareAndSwap(nil, &g) {
		old := n.grant.Load()
		if old.TCP.String() != g.TCP.String() || old.UDP.String() != g.UDP.String() {
			return errors.New("gateway changed port policy during startup")
		}
	}
	return nil
}

func (n *Native) Check(ctx context.Context) error { return n.check(ctx, false) }
func (n *Native) check(ctx context.Context, replacement bool) error {
	if n.session != nil {
		_, err := n.acquire(ctx)
		return err
	}
	var g ports.Grant
	var path link.PacketPath
	var probe *openingProbe
	var err error
	ordered := n.udp != nil && n.udp.ordered
	retry := n.udp != nil && n.udp.retry
	if retry {
		g, path, err = n.pool.CheckRetryPacket(ctx, n.extended, n.udp)
	} else if ordered && n.managed {
		probe = &openingProbe{pool: n.udp}
		check := n.pool.CheckManagedPacket
		if replacement {
			check = n.pool.CheckReplacementPacket
		}
		g, path, err = check(ctx, n.extended, probe)
	} else if ordered {
		g, path, err = n.pool.CheckStreamPacket(ctx, n.extended, n.udp)
	} else {
		g, err = n.pool.CheckPacket(ctx, n.config.UDP, n.extended, n.udp)
	}
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := n.installGrant(g); err != nil {
		return err
	}
	if ordered || retry {
		if n.next != nil {
			u := n.pool.Uplink(path)
			if u == nil {
				return ErrDenied
			}
			u.Retired = n.retired
			n.uplink.CompareAndSwap(nil, u)
		}
		n.udp.mu.Lock()
		n.udp.preferred, n.udp.preferH2 = path.Address, path.H2
		if probe != nil {
			probe.accept(path)
		}
		n.udp.mu.Unlock()
	}
	return nil
}
