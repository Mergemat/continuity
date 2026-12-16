package link

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Mergemat/continuity/exchange"
)

// An authenticated HTTP/3 throughput win can leave an older TCP socket
// draining. Allow one on-demand standby per affected address. No
// probes, background workers or displacement of existing streams.
type carrier struct {
	*http.Transport
	address       string
	mu            sync.Mutex
	until         time.Time
	opening       chan struct{}
	cancel        context.CancelFunc
	tried, closed bool
	fresh         *http.ClientConn
	bounded       *http.Transport
}

// A verified standby HEAD or an authenticated cursor retry can
// qualify this socket. The admission deadline never moves it back.
type relief struct {
	interrupted atomic.Bool // watchdog expired before the original could be used
	c           *carrier
	prefix      <-chan bool
	until       time.Time // a cursor retry cannot borrow a later flow's window
	selected    atomic.Pointer[http.ClientConn]
}

func (r *relief) WaitForPrefix(done <-chan bool) { r.prefix = done }

func (c *carrier) SlowCarrier() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed && c.opening == nil && time.Now().After(c.until) {
		c.until = time.Now().Add(8 * time.Second)
		c.tried = false
	}
	return c.until
}

// Keep eligibility local to the HTTP/2 stream which lost a managed
// throughput comparison. No other transfer may move as a result.
type direct struct {
	c        *carrier
	recovery atomic.Pointer[relief]
	limited  atomic.Bool
}

// A completed speed comparison may retire an idle pool socket only.
func (d *direct) CloseIdleConnections() { d.c.Transport.CloseIdleConnections() }

func (d *direct) SlowCarrier() {
	d.recovery.Store(&relief{c: d.c, until: d.c.SlowCarrier()})
}

// A stalled or interrupted spare does not prove the original socket failed.
// Withdraw it from this exchange only, at most once. Other live
// readers of the same connection keep their own cancellation handles.
func (d *direct) WithdrawResume() bool {
	r := d.recovery.Load()
	if r == nil || (r.selected.Load() == nil && !r.interrupted.Load()) {
		return false
	}
	d.c.mu.Lock()
	defer d.c.mu.Unlock()
	return !d.c.closed && d.recovery.CompareAndSwap(r, nil)
}

// UseRecoveryConn affects only this exchange. Active readers and
// unrelated sessions keep their original connection and receive window.
func (d *direct) UseRecoveryConn() { d.limited.Store(true) }

// Share at most one additional TCP connection per pinned address. A
// smaller receive window limits how much data can queue ahead of another
// stream's headers or upload receipt on a slow link.
func (c *carrier) recoverRequest(req *http.Request) (*http.Response, error) {
	c.mu.Lock()
	if c.closed || !c.matches(req) {
		c.mu.Unlock()
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, net.ErrClosed
	}
	if c.bounded == nil {
		t := c.Transport.Clone()
		t.MaxConnsPerHost = 1
		if t.HTTP2 == nil {
			t.HTTP2 = new(http.HTTP2Config)
		}
		t.HTTP2.MaxReceiveBufferPerConnection = 128 << 10
		t.HTTP2.MaxReceiveBufferPerStream = 64 << 10
		c.bounded = t
	}
	t := c.bounded
	c.mu.Unlock()
	return t.RoundTrip(req)
}

func (d *direct) RoundTrip(req *http.Request) (*http.Response, error) {
	if r := d.recovery.Load(); r != nil {
		return r.RoundTrip(req)
	}
	if d.limited.Load() && (req.Method == http.MethodGet || req.Method == http.MethodHead || req.Method == http.MethodDelete ||
		req.Method == http.MethodPut && req.ContentLength >= 0 && req.ContentLength <= exchange.MaxPrefix ||
		req.Method == http.MethodPost && req.ContentLength == 0) {
		return d.c.recoverRequest(req)
	}
	return d.c.Transport.RoundTrip(req)
}

func (d *direct) ResumeFlow(req *http.Request, valid func(*http.Response) bool) (*http.Response, error) {
	r := d.recovery.Load()
	if r == nil || r.selected.Load() != nil || !time.Now().Before(r.until) {
		return d.RoundTrip(req)
	}
	if req.Method != http.MethodGet || req.Body != nil || req.ContentLength != 0 || valid == nil || !r.c.matches(req) {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, errors.New("invalid recovery request")
	}
	return r.qualify(req, valid)
}

func (c *carrier) next() http.RoundTripper {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed && time.Now().Before(c.until) {
		return &relief{c: c}
	}
	return &direct{c: c}
}

func (c *carrier) close() {
	c.mu.Lock()
	c.closed = true
	cc, stop, bounded := c.fresh, c.cancel, c.bounded
	c.mu.Unlock()
	if bounded != nil {
		bounded.CloseIdleConnections()
	}
	if stop != nil {
		stop()
	}
	if cc != nil {
		closeIdle := func(conn *http.ClientConn) {
			if conn.InFlight() == 0 {
				conn.SetStateHook(nil)
				conn.Close()
			}
		}
		cc.SetStateHook(closeIdle)
		closeIdle(cc)
	}
	c.CloseIdleConnections()
}

func (c *carrier) matches(req *http.Request) bool {
	return req.URL != nil && req.URL.Scheme == "https" && req.URL.Host == c.address && req.Host == c.address
}

func (r *relief) RoundTrip(req *http.Request) (*http.Response, error) {
	c := r.c
	if !r.c.matches(req) {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, errors.New("unexpected carrier target")
	}
	if cc := r.selected.Load(); cc != nil {
		// A GOAWAY before reservation can use the old authenticated pool.
		// Once handed to RoundTrip a payload is never replayed here.
		if cc.Reserve() == nil {
			return cc.RoundTrip(req)
		}
	} else if r.prefix != nil && req.Method == http.MethodHead && (req.Body == nil || req.Body == http.NoBody) && req.ContentLength == 0 {
		// A healthy QUIC prefix keeps the original standby. Don't wait
		// indefinitely. The prefix timeout itself depends on this HEAD.
		select {
		case ok, pending := <-r.prefix:
			if !pending {
				return nil, context.Canceled
			}
			if !ok {
				return r.standby(req)
			}
		case <-req.Context().Done():
			return nil, req.Context().Err()
		case <-time.After(600 * time.Millisecond):
			return r.standby(req)
		}
	}
	return c.Transport.RoundTrip(req)
}

// The first verified response qualifies the new socket. Other flows
// cannot use it until that response arrives. One attempt per window,
// using the existing pinned Transport's DialContext, TLS and ALPN.
func (r *relief) standby(req *http.Request) (*http.Response, error) {
	return r.qualify(req, nil)
}

func (r *relief) qualify(req *http.Request, valid func(*http.Response) bool) (*http.Response, error) {
	c := r.c
	ctx, cancel := context.WithTimeout(req.Context(), 3*time.Second)
	defer cancel()
	c.mu.Lock()
	for c.opening != nil && ctx.Err() == nil {
		ready := c.opening
		c.mu.Unlock()
		select {
		case <-ready:
		case <-ctx.Done():
		}
		c.mu.Lock()
	}
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	if ctx.Err() != nil || !time.Now().Before(c.until) {
		c.mu.Unlock()
		return r.originalRequest(req)
	}
	cc := c.fresh
	first := cc == nil || cc.Err() != nil
	if first {
		if c.tried {
			c.mu.Unlock()
			return r.originalRequest(req)
		}
		c.tried = true
		c.opening = make(chan struct{})
		c.cancel = cancel
	} else if cc.Reserve() != nil {
		c.mu.Unlock()
		return r.originalRequest(req)
	}
	c.mu.Unlock()

	var res *http.Response
	var err error
	if first {
		cc, err = c.Transport.NewClientConn(ctx, "https", c.address)
	}
	if err == nil {
		if valid != nil {
			// A live cursor uses its download watchdog, including after
			// the short standby context ends. Pool shutdown must still
			// interrupt an unpublished connection awaiting headers.
			if first {
				c.mu.Lock()
				if c.closed {
					err = net.ErrClosed
				} else {
					c.cancel = func() { cc.Close() }
				}
				c.mu.Unlock()
			}
			if err == nil {
				res, err = cc.RoundTrip(req)
			}
		} else {
			res, err = cc.RoundTrip(req.WithContext(ctx))
		}
	}
	ok := err == nil && res.StatusCode == http.StatusOK && res.ProtoMajor == 2 && res.TLS != nil && res.TLS.Version == tls.VersionTLS13 && len(res.TLS.VerifiedChains) > 0
	if ok && valid != nil {
		ok = valid(res)
	} else if ok && req.Header.Get("Exchange-Target") != "" {
		v := res.Header.Values("Exchange-Connected")
		ok = len(v) == 1 && v[0] == "1"
	}
	if ok {
		r.selected.Store(cc)
	}
	if first {
		c.mu.Lock()
		if ok && !c.closed {
			c.fresh = cc
		} else if cc != nil {
			cc.Close()
		}
		close(c.opening)
		c.opening, c.cancel = nil, nil
		c.mu.Unlock()
	}
	if err != nil {
		return r.originalRequest(req)
	}
	return res, nil
}

// A transport failure can retry the same bodyless operation once.
// An HTTP rejection, expired caller or closed pool is never retried.
func (r *relief) originalRequest(req *http.Request) (*http.Response, error) {
	c := r.c
	if err := req.Context().Err(); err != nil {
		r.interrupted.Store(true)
		return nil, err
	}
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	return c.Transport.RoundTrip(req)
}
