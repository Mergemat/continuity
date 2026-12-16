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
}

// Only a successful standby HEAD can move this individual exchange
// off the original pool. The admission deadline never moves it back.
type relief struct {
	c        *carrier
	prefix   <-chan bool
	selected atomic.Pointer[http.ClientConn]
}

func (r *relief) WaitForPrefix(done <-chan bool) { r.prefix = done }

func (c *carrier) SlowCarrier() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed && c.opening == nil && time.Now().After(c.until) {
		c.until = time.Now().Add(8 * time.Second)
		c.tried = false
	}
}

func (c *carrier) next() http.RoundTripper {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed && time.Now().Before(c.until) {
		return &relief{c: c}
	}
	return c
}

func (c *carrier) close() {
	c.mu.Lock()
	c.closed = true
	cc, stop := c.fresh, c.cancel
	c.mu.Unlock()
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

func (r *relief) RoundTrip(req *http.Request) (*http.Response, error) {
	c := r.c
	if req.URL == nil || req.URL.Scheme != "https" || req.URL.Host != c.address || req.Host != c.address {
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

// The first real bodyless HEAD qualifies the new socket. Other flows
// cannot use it until that response arrives. One attempt per window,
// using the existing pinned Transport's DialContext, TLS and ALPN.
func (r *relief) standby(req *http.Request) (*http.Response, error) {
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
		return c.originalHead(req)
	}
	cc := c.fresh
	first := cc == nil || cc.Err() != nil
	if first {
		if c.tried {
			c.mu.Unlock()
			return c.originalHead(req)
		}
		c.tried = true
		c.opening = make(chan struct{})
		c.cancel = cancel
	} else if cc.Reserve() != nil {
		c.mu.Unlock()
		return c.originalHead(req)
	}
	c.mu.Unlock()

	var res *http.Response
	var err error
	if first {
		cc, err = c.Transport.NewClientConn(ctx, "https", c.address)
	}
	if err == nil {
		res, err = cc.RoundTrip(req.WithContext(ctx))
	}
	ok := err == nil && res.StatusCode == http.StatusOK && res.ProtoMajor == 2 && res.TLS != nil && res.TLS.Version == tls.VersionTLS13 && len(res.TLS.VerifiedChains) > 0
	if ok && req.Header.Get("Exchange-Target") != "" {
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
		return c.originalHead(req)
	}
	return res, nil
}

// A transport failure can retry this same session's empty HEAD once.
// An HTTP rejection, expired caller or closed pool is never retried.
func (c *carrier) originalHead(req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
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
