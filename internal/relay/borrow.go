package relay

import (
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/link"
)

const (
	openingHeader  = "Continuity-Exchange"
	openingVersion = "first-1"
)

func exactOpening(h http.Header) bool {
	v := h.Values(openingHeader)
	return len(v) == 1 && v[0] == openingVersion
}

// One witness per managed grant race. Do not publish losing responses or
// transfer an opening hint to a redial, different address, or another check.
type openingProbe struct {
	pool *udpPool
	mu   sync.Mutex
	seen map[string]checkedOpening
}

type checkedOpening struct {
	path *udpTransport
	hint exchange.OpeningHint
}

func (p *openingProbe) RoundTrip(r *http.Request) (*http.Response, error) {
	if r == nil || r.URL == nil || r.Method != "HEAD" || r.URL.Scheme != "https" || r.URL.RequestURI() != "/packet" || r.Host != r.URL.Host ||
		len(r.Header.Values("Continuity-UDP")) != 1 || r.Header.Get("Continuity-UDP") != "1" ||
		len(r.Header.Values(deliveryHeader)) != 1 || r.Header.Get(deliveryHeader) != deliveryVersion {
		return nil, ErrDenied
	}
	path, err := p.pool.acquire(r.Context(), r.URL.Host)
	if err != nil {
		return nil, err
	}
	req := r.Clone(r.Context())
	req.Header.Set(openingHeader, openingVersion)
	res, err := path.h3.RoundTrip(req)
	if hint, ok := exchange.HTTP3Opening(res); err == nil && ok && res.Request == req {
		p.mu.Lock()
		if p.seen == nil {
			p.seen = make(map[string]checkedOpening)
		}
		p.seen[r.URL.Host] = checkedOpening{path, hint}
		p.mu.Unlock()
	}
	return res, err
}

// Called under udpPool.mu, only after the full ordered grant and port
// policy passed validation and matched any existing policy.
func (p *openingProbe) accept(winner link.PacketPath) {
	o := &p.pool.opening
	o.path = nil
	if winner.H2 || o.stop {
		return
	}
	p.mu.Lock()
	candidate := p.seen[winner.Address]
	p.mu.Unlock()
	if path := candidate.path; path != nil && p.pool.paths[winner.Address] == path && p.pool.warm(winner.Address) {
		o.checkedOpening = candidate
		o.until = time.Now().Add(3 * time.Second)
	}
}

type firstOpening struct {
	checkedOpening
	until  time.Time
	active *startupTransport
	stop   bool
	used   int
}
type startupTransport struct {
	pool      *udpPool
	path      *udpTransport
	address   string
	fallback  http.RoundTripper
	detached  bool
	withdrawn bool
}

// Caller holds p.mu.
func (p *udpPool) mayLend() bool {
	o := &p.opening
	addr := p.preferred
	return o.active == nil && !o.stop && o.path != nil && o.used < 2 && !p.preferH2 &&
		p.paths[addr] == o.path && p.ctx.Err() == nil && p.warm(addr) && time.Now().Before(o.until)
}
func (p *udpPool) canLend() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mayLend()
}
func (p *udpPool) lend(c *exchange.Client) func() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.mayLend() {
		return nil
	}
	o := &p.opening
	addr := p.preferred
	t := &startupTransport{pool: p, path: o.path, address: addr}
	if !c.BindOpening(o.hint, func(old http.RoundTripper) exchange.StartupTransport {
		t.fallback = old
		return t
	}) {
		return nil
	}
	o.active = t
	o.used++
	return func() {
		p.mu.Lock()
		if o.active != t {
			p.mu.Unlock()
			return
		}
		o.active = nil
		// A split transport belongs only to this one flow. Its final DELETE
		// or bounded abort is complete. Do not wait for QUIC idle expiry.
		closePath := t.detached && t.path.waiters == 0
		p.mu.Unlock()
		if closePath {
			t.path.conn.CloseWithError(0, "")
		}
	}
}

// A fresh stream per request. Never repeat a failed request here. The
// exchange layer owns session identity, part numbers and replay decisions.
func (t *startupTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r == nil || r.URL == nil || r.URL.Host != t.address || r.Host != t.address || r.URL.Scheme != "https" {
		return nil, ErrDenied
	}
	if err := t.pool.ctx.Err(); err != nil {
		return nil, err
	}
	if !t.Borrowing() {
		return t.fallback.RoundTrip(r)
	}
	// A dead old tuple must not hold the only usable HTTP/3 path for
	// the entire target dial deadline. Any received packet preserves
	// the usual deadline. This signal never authorizes a target.
	var stop func()
	if exchange.IsStart(r) {
		rx := t.path.conn.ConnectionStats().PacketsReceived
		ctx, cancel := watchWarmOpen(r.Context(), udpProbeTimeout(t.path), func() bool {
			return t.path.conn.ConnectionStats().PacketsReceived != rx
		})
		r = r.WithContext(ctx)
		stop = cancel
	}
	res, err := t.path.h3.RoundTrip(r)
	if stop != nil {
		if err != nil {
			stop()
		} else {
			res.Body = &firstResponse{res.Body, stop}
		}
	}
	// A completed download cancels any remaining credit requests.
	// Withdrawing here would discard a healthy connection at EOF.
	// A failed opening and any actual retry still retire the loan.
	if err != nil && (stop != nil || r.Context().Err() == nil) {
		t.WithdrawOpening()
	}
	return res, err
}

type firstResponse struct {
	io.ReadCloser
	stop func()
}

func (b *firstResponse) Close() error {
	defer b.stop()
	return b.ReadCloser.Close()
}

// Called under p.mu before choosing the first association. If a flow is
// still borrowing the grant, leave its stream undisturbed and acquire a
// distinct transport on actual demand. The owner still closes both.
func (p *udpPool) stopLending() {
	o := &p.opening
	if o.stop {
		return
	}
	o.stop = true
	if t := o.active; t != nil && p.paths[t.address] == t.path {
		delete(p.paths, t.address)
		t.detached = true
	}
	o.path = nil
}

func (t *startupTransport) Borrowing() bool {
	p := t.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	return !t.withdrawn && p.ctx.Err() == nil && p.opening.active == t && t.path.conn.Context().Err() == nil &&
		(t.detached || p.opening.path == t.path && p.paths[t.address] == t.path)
}
func (t *startupTransport) WithdrawOpening() {
	p := t.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	t.withdrawn = true
	if p.opening.active == t && p.opening.path == t.path {
		p.opening.path = nil
		if p.paths[t.address] == t.path {
			delete(p.paths, t.address)
			t.detached = true
		}
	}
}

// An authenticated download may leave one extra sequential opening on
// this socket. Any UDP association, path replacement or withdrawal wins.
func (t *startupTransport) RetainOpening(hint exchange.OpeningHint, until time.Time) {
	p := t.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	o := &p.opening
	if o.active != t || o.path != t.path || t.withdrawn || t.detached || o.stop ||
		p.preferred != t.address || p.paths[t.address] != t.path || p.preferH2 ||
		p.ctx.Err() != nil || !p.warm(t.address) || !time.Now().Before(until) {
		return
	}
	o.hint = hint
	o.used = 1
	o.until = until
}
