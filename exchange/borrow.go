package exchange

import (
	"crypto/tls"
	"net/http"
)

// OpeningHint describes a prefix-capable HTTP/3 connection, scoped to
// its original authority. Only the managing caller can validate the
// packet permissions and keep this hint paired with the pinned transport.
type OpeningHint struct{ address string }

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
		if path.Address != hint.address || path.Transport == nil || (ok && warm != i) {
			continue
		}
		c.opening = &startupPath{index: i}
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
