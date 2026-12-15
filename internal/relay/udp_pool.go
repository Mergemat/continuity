package relay

import (
	"context"
	"crypto/tls"
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// A pool belongs exclusively to one Native instance and uplink. Each
// destination flow gets its own CONNECT stream, reassembly and epoch.
// Sharing stops at the authenticated QUIC transport.
type udpPool struct {
	ctx     context.Context
	cancel  context.CancelFunc
	cfg     *tls.Config
	device  string
	mu      sync.Mutex
	paths   map[string]*udpTransport
	workers sync.WaitGroup
}
type udpTransport struct {
	ready chan struct{}
	conn  *quic.Conn
	h3    *http3.ClientConn
	err   error
}

func newUDPPool(parent context.Context, cfg *tls.Config, device string) *udpPool {
	ctx, cancel := context.WithCancel(parent)
	return &udpPool{ctx: ctx, cancel: cancel, cfg: cfg, device: device, paths: make(map[string]*udpTransport)}
}
func (p *udpPool) close() {
	p.mu.Lock()
	p.cancel()
	p.mu.Unlock()
	p.workers.Wait()
}

func dialUDPPath(ctx context.Context, cfg *tls.Config, remote, device string) (*quic.Conn, *http3.ClientConn, error) {
	addr, err := netip.ParseAddrPort(remote)
	if err != nil {
		return nil, nil, err
	}
	tc := cfg.Clone()
	tc.ServerName = addr.Addr().Unmap().String()
	tc.NextProtos = []string{http3.NextProtoH3}
	conn, err := dialUDPLink(ctx, addr, tc, device)
	if err != nil {
		return nil, nil, err
	}
	tr := http3.Transport{EnableDatagrams: true, DisableCompression: true, MaxResponseHeaderBytes: 8192}
	h := tr.NewClientConn(conn)
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case <-h.Context().Done():
		err = h.Context().Err()
	case <-h.ReceivedSettings():
		if !h.Settings().EnableExtendedConnect || !h.Settings().EnableDatagrams {
			err = ErrDenied
		}
	}
	if err != nil {
		conn.CloseWithError(0, "")
		return nil, nil, err
	}
	return conn, h, nil
}

// A dial is tied to the owner, not the first waiting flow. The ready
// channel publishes all three fields together to simultaneous openers.
func (p *udpPool) acquire(ctx context.Context, remote string) (*udpTransport, error) {
	p.mu.Lock()
	if p.ctx.Err() != nil {
		p.mu.Unlock()
		return nil, p.ctx.Err()
	}
	path := p.paths[remote]
	if path != nil {
		select {
		case <-path.ready:
			if path.err != nil || path.conn.Context().Err() != nil {
				path = nil
			}
		default:
		}
	}
	if path == nil {
		path = &udpTransport{ready: make(chan struct{})}
		p.paths[remote] = path
		p.workers.Go(func() {
			defer p.retire(remote, path)
			dial, cancel := context.WithTimeout(p.ctx, 3*time.Second)
			path.conn, path.h3, path.err = dialUDPPath(dial, p.cfg, remote, p.device)
			cancel()
			close(path.ready)
			if path.err != nil {
				return
			}
			select {
			case <-p.ctx.Done():
				path.conn.CloseWithError(0, "")
			case <-path.conn.Context().Done():
			}
		})
	}
	p.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-path.ready:
		return path, path.err
	}
}

// Retiring an unhealthy path prevents new attachments. Existing streams
// may finish on it. The QUIC idle timeout bounds its remaining lifetime.
func (p *udpPool) retire(remote string, path *udpTransport) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.paths[remote] == path {
		delete(p.paths, remote)
	}
	p.mu.Unlock()
}

func (l *udpLink) close(stalled bool) {
	if l.pool == nil {
		l.conn.CloseWithError(0, "")
		return
	}
	if stalled {
		l.pool.retire(l.remote, l.path)
	}
	l.stream.CancelRead(0)
	l.stream.CancelWrite(0)
}
