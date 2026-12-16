package relay

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/Mergemat/continuity/internal/link"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// A pool belongs exclusively to one Native instance and uplink. Each
// destination flow gets its own CONNECT stream, reassembly and epoch.
// Sharing stops at the authenticated outer transport.
type udpPool struct {
	// Installed before publication only on managed ordered pools. Closing
	// the prior uplink ends its attachment, not the application flow.
	current func() *Native
	opening firstOpening // protected by mu
	ordered bool
	pinned  *link.Pool

	preferH2  bool // protected by mu, like preferred
	repair    bool
	retry     bool
	ctx       context.Context
	cancel    context.CancelFunc
	cfg       *tls.Config
	device    string
	index     int
	mu        sync.Mutex
	paths     map[string]*udpTransport
	preferred string
	workers   sync.WaitGroup
}
type udpTransport struct {
	// cancelDial and waiters are protected by udpPool.mu.
	cancelDial context.CancelFunc
	waiters    int
	ready      chan struct{}
	conn       *quic.Conn
	h3         *http3.ClientConn
	err        error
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

func dialUDPPath(ctx context.Context, cfg *tls.Config, remote, device string, index int) (*quic.Conn, *http3.ClientConn, error) {
	addr, err := netip.ParseAddrPort(remote)
	if err != nil {
		return nil, nil, err
	}
	tc := cfg.Clone()
	tc.ServerName = addr.Addr().Unmap().String()
	tc.NextProtos = []string{http3.NextProtoH3}
	conn, err := dialUDPLink(ctx, addr, tc, device, index)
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

// RoundTrip is used only for HEAD /packet on internal, pinned gateway
// paths. No CONNECT or destination quota is consumed. Cancellation by a
// faster HTTP/2 response cancels the request, not the shared handshake.
func (p *udpPool) RoundTrip(req *http.Request) (*http.Response, error) {
	if p == nil || req.Method != http.MethodHead || req.URL.Scheme != "https" || req.URL.RequestURI() != "/packet" {
		return nil, ErrDenied
	}
	remote := req.URL.Host
	path, err := p.acquire(req.Context(), remote)
	if err != nil {
		return nil, err
	}
	return path.h3.RoundTrip(req)
}

// Called under mu. A completed handshake is an address hint, never a
// replacement for the authenticated response and per-flow admission.
func (p *udpPool) warm(remote string) bool {
	path := p.paths[remote]
	if path == nil {
		return false
	}
	select {
	case <-path.ready:
		return path.err == nil && path.conn.Context().Err() == nil
	default:
		return false
	}
}

// A dial is tied to the owner, not the first waiting flow. The ready
// channel publishes all three fields together to simultaneous openers.
func (p *udpPool) begin(remote string) (*udpTransport, error) {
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
		dial, cancel := context.WithTimeout(p.ctx, 3*time.Second)
		path = &udpTransport{ready: make(chan struct{}), cancelDial: cancel}
		p.paths[remote] = path
		p.workers.Go(func() {
			defer p.retire(remote, path)
			path.conn, path.h3, path.err = dialUDPPath(dial, p.cfg, remote, p.device, p.index)
			cancel()
			p.mu.Lock()
			discarded := p.paths[remote] != path
			close(path.ready)
			p.mu.Unlock()
			if discarded && path.conn != nil {
				path.conn.CloseWithError(0, "")
				return
			}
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
	path.waiters++
	p.mu.Unlock()
	return path, nil
}

func (p *udpPool) acquire(ctx context.Context, remote string) (*udpTransport, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	path, err := p.begin(remote)
	if err != nil {
		return nil, err
	}
	defer p.release(remote, path, false)
	return path.wait(ctx)
}

// A losing handshake may be canceled only when nobody else needs it.
// An established connection can have active streams and must stay open.
func (p *udpPool) release(remote string, path *udpTransport, discard bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	path.waiters--
	if !discard || path.waiters != 0 || p.paths[remote] != path {
		return
	}
	select {
	case <-path.ready:
	default:
		delete(p.paths, remote)
		path.cancelDial()
	}
}

func (path *udpTransport) wait(ctx context.Context) (*udpTransport, error) {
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
		if p.opening.path == path {
			p.opening.path = nil
		}
		if p.preferred == remote {
			p.preferred = ""
		}
	}
	p.mu.Unlock()
}

func (l *udpLink) close(stalled bool) {
	if l.h2 != nil {
		if stalled && l.pool != nil {
			l.pool.pinned.RetirePacketH2(l.remote, l.h2Path)
		}
		l.h2.Close()
		return
	}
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
