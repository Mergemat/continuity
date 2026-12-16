package relay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Mergemat/continuity/exchange"
)

const handoffLease = 10 * time.Second

// Roaming owns exactly one published Native, plus at most one candidate.
// The packet stack and flow bridge keep this handler for their lifetime.
// Readers never wait for interface lookup, a TLS handshake or cleanup.
type Roaming struct {
	parent  context.Context
	active  atomic.Pointer[Native]
	mu      sync.Mutex
	closed  bool
	pending *candidate
	closing sync.WaitGroup
}

type candidate struct {
	n       *Native
	index   int
	expires time.Time
	timer   *time.Timer
}

// EnableRoaming transfers ownership before the core's first Check.
// Only the managed, resumable packet mode has a handoff contract.
func EnableRoaming(ctx context.Context, n *Native) *Roaming {
	if !n.managed || n.udp == nil || !n.udp.ordered || n.udp.pinned != n.pool || n.next != nil {
		return nil
	}
	r := &Roaming{parent: ctx}
	r.attach(n)
	r.active.Store(n)
	if n.dns != nil {
		n.dns.current = r.currentNative
	}
	return r
}

func (r *Roaming) attach(n *Native) {
	life, cancel := context.WithCancel(r.parent)
	n.retire = cancel
	n.retired = make(chan struct{})
	n.pool.BindLifetime(life)
	n.udp.current = r.currentNative
	n.next = func() *exchange.Uplink {
		cur := r.currentNative()
		if cur == n || cur == nil {
			return nil
		}
		return cur.uplink.Load()
	}
}
func (r *Roaming) currentNative() *Native { return r.active.Load() }

func (r *Roaming) Check(ctx context.Context) error         { return r.currentNative().Check(ctx) }
func (r *Roaming) Allow(dst netip.AddrPort, udp bool) bool { return r.currentNative().Allow(dst, udp) }
func (r *Roaming) TCP(ctx context.Context, c net.Conn, dst netip.AddrPort) {
	r.currentNative().TCP(ctx, c, dst)
}
func (r *Roaming) UDP(ctx context.Context, c net.Conn, dst netip.AddrPort) {
	r.currentNative().UDP(ctx, c, dst)
}
func (r *Roaming) UDPDiagnosticsEnabled() bool { return r.currentNative().UDPDiagnosticsEnabled() }

func approvedInterface(name string, index int) bool {
	if index <= 0 || name == "" || len(name) > 15 {
		return false
	}
	dev, err := net.InterfaceByIndex(index)
	return err == nil && dev.Name == name && dev.Flags&net.FlagUp != 0
}

// The parent may prefer either original literal IP. Always take the
// matching port, credentials and grant expectations from the old core.
func (n *Native) nextConfig(name, ip string) (NativeConfig, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.String() != ip || addr.Is4In6() || addr.Zone() != "" {
		return NativeConfig{}, ErrDenied
	}
	c := n.config
	first, err := netip.ParseAddrPort(c.Remote)
	if err != nil {
		return NativeConfig{}, ErrDenied
	}
	if first.Addr() != addr {
		other, err := netip.ParseAddrPort(c.AlternateRemote)
		if err != nil || other.Addr() != addr {
			return NativeConfig{}, ErrDenied
		}
		c.Remote, c.AlternateRemote = c.AlternateRemote, c.Remote
	}
	c.Interface = name
	return NativeConfig{ClientConfig: c, Managed: true, Extended: n.extended, UDPStream: true, DNSLinkLocal: n.linkDNS, DNSHTTPSIP: n.dnsIP}, nil
}

// Prepare is serialized with Commit, Abort and Close by the control reader.
// A fresh pool always performs its own authenticated grant check. The
// candidate remains private and cannot receive application traffic yet.
func (r *Roaming) Prepare(parent context.Context, name string, index int, ip string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.pending != nil || !approvedInterface(name, index) || r.parent.Err() != nil {
		return ErrDenied
	}
	old := r.currentNative()
	if old.grant.Load() == nil {
		return ErrDenied
	}
	cfg, err := old.nextConfig(name, ip)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	n, err := openNative(r.parent, cfg, old.tls, index)
	if err != nil {
		return err
	}
	r.attach(n)
	if err = n.check(ctx, true); err != nil {
		n.Close()
		return err
	}
	before, after := old.ports(), n.ports()
	if before.TCP.String() != after.TCP.String() || before.UDP.String() != after.UDP.String() || ctx.Err() != nil || r.parent.Err() != nil || !approvedInterface(name, index) {
		n.Close()
		return errors.New("replacement uplink or policy changed")
	}
	// Transfer the same resolver only after confirming the gateway and
	// policy. Preparation and retirement never close its inner TLS stream.
	n.dns = old.dns
	p := &candidate{n: n, index: index, expires: time.Now().Add(handoffLease)}
	r.pending = p
	p.timer = time.AfterFunc(handoffLease, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.pending == p {
			r.discard()
		}
	})
	return nil
}

// Called with mu held. Cleanup cannot delay a commit acknowledgement.
func (r *Roaming) dispose(n *Native) { r.closing.Go(n.closeUplink) }
func (r *Roaming) discard() {
	p := r.pending
	if p != nil {
		r.pending = nil
		p.timer.Stop()
		r.dispose(p.n)
	}
}
func (r *Roaming) Abort() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.discard()
}
func (r *Roaming) Commit() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.pending
	if p == nil || r.closed || r.parent.Err() != nil || !time.Now().Before(p.expires) || !approvedInterface(p.n.config.Interface, p.index) {
		r.discard()
		return ErrDenied
	}
	p.timer.Stop()
	r.pending = nil
	old := r.active.Swap(p.n)
	close(old.retired)
	r.dispose(old)
	return nil
}

func (r *Roaming) Close() {
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		r.discard()
		n := r.currentNative()
		close(n.retired)
		r.closing.Go(n.Close)
	}
	r.mu.Unlock()
	r.closing.Wait()
}
