package exchange

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"syscall"
	"time"
)

// Only positive evidence of a transport failure can qualify a path.
// An HTTP rejection, identity failure or pending opening never does.
func routeFailure(err error) bool {
	var e net.Error
	return errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETDOWN) || errors.Is(err, syscall.EADDRNOTAVAIL) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.As(err, &e) && e.Timeout()
}

// Both paths at the other address failed to open. Use the transport
// of the authenticated active stream, never a new opening or target.
func (c *Client) unconfirmedFamily(i int) (int, bool) {
	a := c.Active()
	j := a ^ 2
	return j, len(c.paths) == 4 && c.PreferH2 && c.target != "" &&
		c.Streaming() && c.received.Load() != 0 &&
		a/2 == i/2 && c.ready[a].Load() && c.negotiated[a].Load() && c.usable(j) &&
		c.unreachable[j].Load() && c.unreachable[j^1].Load() &&
		!c.ready[j].Load() && !c.ready[j^1].Load()
}

func (c *Client) lateFamily(i int, err error, by time.Time) (int, bool) {
	j, ok := c.unconfirmedFamily(i)
	return j, !by.IsZero() && ok && routeFailure(err)
}

func (c *Client) adoptFamily(j int) {
	c.confirmCredit(c.received.Load())
	c.negotiated[j].Store(true)
	c.ready[j].Store(true)
}

// A bodyless GET or receipt under /flow cannot open a gateway session.
// Charge its headers to the failed retry's remaining time. Only an
// authenticated cursor response makes the path available for writes.
func (c *Client) resumeFamily(ctx context.Context, j int, by time.Time, credit uint64) (*firstStream, error) {
	p := c.paths[j]
	cursor, method := credit, http.MethodPost
	if credit == 0 {
		cursor, method = c.received.Load(), http.MethodGet
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	req, err := http.NewRequestWithContext(ctx, method, "https://"+p.Address+"/"+c.id+"/flow"+partKey(cursor), nil)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Cache-Control", "no-store")
	limit := time.Until(by)
	if limit <= 0 {
		cancel()
		return nil, context.DeadlineExceeded
	}
	timer := time.AfterFunc(limit, cancel)
	c.retries.Add(1)
	c.attempts.Add(1)
	res, err := p.Transport.RoundTrip(req)
	timely := timer.Stop()
	if err != nil {
		cancel()
		return nil, err
	}
	verified := res.ProtoMajor == 3-j%2 && res.TLS != nil && res.TLS.Version == tls.VersionTLS13 &&
		res.TLS.HandshakeComplete && len(res.TLS.VerifiedChains) > 0
	if !verified || credit == 0 && !validFlow(res) || credit != 0 && res.StatusCode != http.StatusNoContent {
		cancel()
		res.Body.Close()
		return nil, errRejected
	}
	if !timely || !time.Now().Before(by) || ctx.Err() != nil || !c.usable(j) {
		cancel()
		res.Body.Close()
		return nil, context.DeadlineExceeded
	}
	if credit != 0 {
		cancel()
		res.Body.Close()
		return nil, nil
	}
	return &firstStream{path: j, response: res, cancel: cancel}, nil
}
