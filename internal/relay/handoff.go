package relay

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Managed keeps the private Celare socket bridge alive across uplink changes.
// Only the control pipe can stage and publish a new path. Application traffic
// always reads the current path without waiting for the candidate handshake.
type Managed struct {
	ctx     context.Context
	active  atomic.Pointer[Native]
	mu      sync.Mutex
	pending *handoff
	closing sync.WaitGroup
}

type handoff struct {
	next    *Native
	expires time.Time
	timer   *time.Timer
}

// Manage takes ownership of a fresh core. The original pinned identities,
// address set and permissions apply for the lifetime of this process.
func Manage(ctx context.Context, n *Native) *Managed {
	m := &Managed{ctx: ctx}
	m.active.Store(n)
	return m
}

func (m *Managed) Check(ctx context.Context) error         { return m.active.Load().Check(ctx) }
func (m *Managed) Allow(dst netip.AddrPort, udp bool) bool { return m.active.Load().Allow(dst, udp) }
func (m *Managed) TCP(ctx context.Context, c net.Conn, dst netip.AddrPort) {
	m.active.Load().TCP(ctx, c, dst)
}
func (m *Managed) UDP(ctx context.Context, c net.Conn, dst netip.AddrPort) {
	m.active.Load().UDP(ctx, c, dst)
}

func liveInterface(name string, index int) bool {
	if index <= 0 || name == "" || len(name) > 15 {
		return false
	}
	for _, prefix := range []string{"utun", "ipsec", "ppp", "tun", "tap", "gif", "stf"} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	dev, err := net.InterfaceByIndex(index)
	return err == nil && dev.Name == name && dev.Flags&net.FlagUp != 0
}

// The controller chooses an interface and one configured address, never a
// port or identity. A fallback here would validate a different route.
func (m *Managed) Prepare(parent context.Context, name string, index int, address string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.active.Load()
	grant := old.grant.Load()
	if m.pending != nil || grant == nil || old.flow.ctx.Err() != nil || !liveInterface(name, index) {
		return ErrDenied
	}
	cfg := old.config
	endpoints, err := gatewayAddresses(cfg.Remote, cfg.AlternateRemote)
	if err != nil {
		return err
	}
	if endpoints[0].Addr().String() != address {
		if len(endpoints) != 2 || endpoints[1].Addr().String() != address {
			return ErrDenied
		}
		cfg.Remote, cfg.AlternateRemote = cfg.AlternateRemote, cfg.Remote
	}
	cfg.Interface = name
	next, err := newFlowNative(m.ctx, cfg, old.tls, old.gatewayPin, index)
	if err != nil {
		return err
	}
	// installGrant compares every successful HEAD against this immutable grant.
	next.grant.Store(grant)
	ctx, cancel := context.WithTimeout(parent, 6*time.Second)
	defer cancel()
	next.flow.live, err = next.dialFlow(ctx, next.flow.addresses[0])
	if err != nil || ctx.Err() != nil || m.ctx.Err() != nil || !liveInterface(name, index) {
		next.Close()
		if err != nil {
			return err
		}
		return ErrDenied
	}
	const lease = 10 * time.Second
	p := &handoff{next: next, expires: time.Now().Add(lease)}
	m.pending = p
	p.timer = time.AfterFunc(lease, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.pending == p {
			m.discard()
		}
	})
	return nil
}

// Never hold up the parent's local commit waiting for an old TCP socket.
func (m *Managed) retire(n *Native) {
	n.flow.cancel()
	m.closing.Go(n.Close)
}
func (m *Managed) discard() {
	if p := m.pending; p != nil {
		m.pending = nil
		p.timer.Stop()
		m.retire(p.next)
	}
}
func (m *Managed) Abort() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.discard()
}
func (m *Managed) Commit() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.pending
	if p == nil || !time.Now().Before(p.expires) || p.next.flow.ctx.Err() != nil ||
		p.next.flow.live.h.Err() != nil || !liveInterface(p.next.config.Interface, p.next.flow.index) {
		m.discard()
		return ErrDenied
	}
	p.timer.Stop()
	m.pending = nil
	m.retire(m.active.Swap(p.next))
	return nil
}
func (m *Managed) Close() {
	m.mu.Lock()
	m.discard()
	current := m.active.Load()
	current.flow.cancel()
	m.mu.Unlock()
	current.Close()
	m.closing.Wait()
}
