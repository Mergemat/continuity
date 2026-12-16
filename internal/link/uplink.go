package link

import (
	"context"
	"errors"
	"net"
	"net/http"
	"syscall"
	"time"

	"github.com/Mergemat/continuity/exchange"
)

// BindLifetime must run before publishing or using the pool. Closing a
// Transport's idle sockets alone would leave outstanding responses on
// a dead interface. QUIC already owns and closes its bound packet socket.
func (p *Pool) BindLifetime(life context.Context) {
	for _, h := range p.carriers {
		if h == nil {
			continue
		}
		dial := h.DialContext
		h.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			if life.Err() != nil {
				return nil, net.ErrClosed
			}
			ctx, cancel := context.WithCancel(ctx)
			stop := context.AfterFunc(life, cancel)
			conn, err := dial(ctx, network, address)
			stop()
			cancel()
			if err != nil {
				return nil, err
			}
			if life.Err() != nil {
				conn.Close()
				return nil, net.ErrClosed
			}
			return &boundConn{conn, context.AfterFunc(life, func() { conn.Close() })}, nil
		}
	}
}

type boundConn struct {
	net.Conn
	stop func() bool
}

func (c *boundConn) Close() error {
	c.stop()
	return c.Conn.Close()
}

// The order may change across uplinks. Each transport keeps the verified
// authority with which it was created. A grant is a path hint only.
func (p *Pool) Uplink(proven PacketPath) *exchange.Uplink {
	out := &exchange.Uplink{Preferred: -1}
	for _, pair := range p.paths {
		for i, path := range pair {
			if path.Address == proven.Address && (i == 1) == proven.H2 {
				out.Preferred = len(out.Paths)
			}
			out.Paths = append(out.Paths, path)
		}
	}
	if out.Preferred < 0 {
		return nil
	}
	return out
}

// A route notification can arrive before a new address is usable.
// Allow one more TCP dial under the same preparation deadline, only
// before TLS or HTTP has started. A denial is always final.
type replacementGrant struct{ http.RoundTripper }

const settleRoute = 1200 * time.Millisecond

func (g replacementGrant) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := g.RoundTripper.RoundTrip(r)
	var op *net.OpError
	if resp != nil || r.Method != http.MethodHead || r.Body != nil || r.URL.RequestURI() != "/packet" ||
		!errors.As(err, &op) || op.Op != "dial" || !(errors.Is(op, syscall.ENETDOWN) || errors.Is(op, syscall.ENETUNREACH) ||
		errors.Is(op, syscall.EHOSTUNREACH) || errors.Is(op, syscall.ECONNREFUSED) || errors.Is(op, syscall.EADDRNOTAVAIL)) {
		return resp, err
	}
	ctx := r.Context()
	if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) <= settleRoute {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(settleRoute):
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return g.RoundTripper.RoundTrip(r.Clone(ctx))
}
