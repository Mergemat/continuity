package exchange

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"time"
)

// OpeningHint describes a prefix-capable HTTP/3 connection, scoped to
// its original authority. Only the managing caller can validate the
// packet permissions and keep this hint paired with the pinned transport.
type OpeningHint struct {
	address   string
	delivered time.Time
}

const (
	renewalLifetime = 3 * time.Second
	renewalKbps     = 5000
)

// HTTP3Opening checks the request and response on a pinned HTTP/3 path.
// It cannot authorize a destination or seed the shared path history.
func HTTP3Opening(r *http.Response) (OpeningHint, bool) {
	if r == nil || r.ProtoMajor != 3 || r.StatusCode != http.StatusNoContent ||
		r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || !r.TLS.HandshakeComplete ||
		r.TLS.NegotiatedProtocol != "h3" || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 ||
		!supportsPrefix(r.Header) || !exact(r.Header, "Continuity-Packet", "1") ||
		!exact(r.Header, "Continuity-Exchange", "first-1") {
		return OpeningHint{}, false
	}
	req := r.Request
	if req == nil || req.Method != http.MethodHead || req.URL == nil ||
		req.URL.Scheme != "https" || req.URL.RequestURI() != "/packet" || req.URL.User != nil ||
		req.URL.Host == "" || req.Host != req.URL.Host || !exact(req.Header, "Continuity-Exchange", "first-1") {
		return OpeningHint{}, false
	}
	return OpeningHint{address: req.URL.Host}, true
}

// StartupTransport returns to the ordinary pinned transport on withdrawal.
// It never retries a request. Implementations must support concurrent use.
type StartupTransport interface {
	http.RoundTripper
	Borrowing() bool
	WithdrawOpening()
}

type startupPath struct {
	index     int
	transport StartupTransport
	delivered time.Time
	standby   *openingStandby
}

// BindOpening wraps one path of a new client before use. The caller must
// first accept the packet grant on that very connection. Keep any healthy
// preferred path. Only an actual open can update the pool's normal history.
func (c *Client) BindOpening(hint OpeningHint, wrap func(http.RoundTripper) StartupTransport) bool {
	if c == nil || c.History == nil || c.once.Load() || c.opening != nil || c.BlocksOnly ||
		hint.address == "" || wrap == nil {
		return false
	}
	warm, ok := c.StartPath()
	for i := 0; i < len(c.paths); i += 2 {
		path := &c.paths[i]
		if path.Address != hint.address || path.Transport == nil {
			continue
		}
		// Only an offer renewed by delivery is allowed to compete
		// with the default HTTP/2 preference on this same address.
		if ok && warm != i && (warm != i+1 || hint.delivered.IsZero()) {
			continue
		}
		c.opening = &startupPath{index: i, delivered: hint.delivered}
		if actual, ok := c.StartPath(); !ok || actual != i {
			c.opening = nil
			return false
		}
		tr := wrap(path.Transport)
		if tr == nil {
			c.opening = nil
			return false
		}
		c.opening.transport = tr
		path.Transport = tr
		return true
	}
	return false
}

func (c *Client) usesOpening(i int) bool {
	return c.opening != nil && c.opening.index == i
}

// Shorten complete silence only after an authenticated target opened.
// The additional transport never counts as an authenticated alternate.
func (c *Client) replaceableOpening(i int) bool {
	return c.usesOpening(i) && c.Streaming() && c.ready[i].Load() && c.negotiated[i].Load() &&
		c.opening.transport.Borrowing()
}

// Only a verified DELETE following healthy delivery can renew a single
// offer on that exact connection. No keepalive or trial packet is sent.
func (c *Client) retainOpening() {
	i := c.Active()
	if !c.usesOpening(i) || !c.started.Load() || !c.PreferH2 || c.SlowDownloadKbps != 0 ||
		c.attached.Load() != nil || c.received.Load() < flowCredit || c.retries.Load() != 0 ||
		c.hedgeWins.Load() != 0 || c.stalls.Load() != 0 || c.SlowSwitches() != 0 {
		return
	}
	sample := c.samples[i]
	until := sample.at.Add(renewalLifetime)
	if sample.kbps < renewalKbps || sample.slow || !time.Now().Before(until) {
		return
	}
	if owner, ok := c.opening.transport.(interface{ RetainOpening(OpeningHint, time.Time) }); ok {
		owner.RetainOpening(OpeningHint{address: c.paths[i].Address, delivered: sample.at}, until)
	}
}

// A fresh delivery can outweigh the default tie break only if that
// connection is reserved for this opening. Preserve evidence of a
// faster peer, a new family, a live winner, or a stalled connection.
func (c *Client) preferBorrowed(now time.Time, i int) bool {
	if !c.usesOpening(i) || now.Sub(c.opening.delivered) >= renewalLifetime {
		return false
	}
	h := c.History
	a, b := h.bulk[i], h.bulk[i^1]
	if a.slow || a.kbps < renewalKbps || !a.at.Equal(c.opening.delivered) ||
		now.Sub(b.at) < 30*time.Second && b.kbps > a.kbps {
		return false
	}
	w := h.live[i/2]
	return w == nil || w.path == i || !now.Before(w.until)
}

// A renewed grant can outlive a stalled HTTP/2 HEAD.
// Only a previously confirmed peer at the same authority
// may replace that pending HEAD with a bodyless cursor GET.
type openingStandby struct {
	cancel context.CancelFunc
	done   chan error
}

func (c *Client) openingHead(ctx context.Context, i int) (context.Context, *openingStandby) {
	if !c.usesOpening(i^1) || c.opening.delivered.IsZero() || !c.PreferH2 || c.SlowDownloadKbps != 0 ||
		c.paths[i].Address != c.paths[i^1].Address || !c.usable(i) {
		return ctx, nil
	}
	h := c.History
	h.mu.Lock()
	now := time.Now()
	known := now.Before(h.startUntil[i]) && !now.Before(h.until[i])
	h.mu.Unlock()
	if !known {
		return ctx, nil
	}
	head, cancel := context.WithCancel(ctx)
	s := &openingStandby{cancel: cancel, done: make(chan error, 1)}
	c.opening.standby = s
	return head, s
}

// Called by the receiver before spending the usual same-path retry.
// Do not replay a denial, a failed handshake or an unanswered dial on
// an unknown address. Even after local cancellation we must validate
// fresh TLS, the cursor version and the response on this exact session.
func (c *Client) retirePendingHead(ctx context.Context, i int) bool {
	if !c.usesOpening(i) || c.opening.standby == nil || c.target == "" || c.stalls.Load() == 0 ||
		c.received.Load() == 0 || c.Active() != i || !c.started.Load() || !c.replaceableOpening(i) ||
		c.hasReserve(i) || c.ready[i^1].Load() || !c.usable(i^1) || c.attached.Load() != nil || ctx.Err() != nil {
		return false
	}
	s := c.opening.standby
	c.opening.standby = nil
	s.cancel()
	select {
	case err := <-s.done:
		return errors.Is(err, context.Canceled) && ctx.Err() == nil && c.usable(i^1) && !c.ready[i^1].Load()
	case <-ctx.Done():
	case <-time.After(min(c.timeout/8, 250*time.Millisecond)):
	}
	return false
}
