package exchange

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"time"
)

// A gateway advertises this operation on authenticated cursor opens.
// It commits upload part zero and returns the ordinary download stream.
const (
	startHeader   = "Exchange-Start"
	startVersion  = "prefix-1"
	MaxPrefix     = 16 << 10
	startLifetime = time.Minute
)

func exact(h http.Header, name, value string) bool {
	v := h.Values(name)
	return len(v) == 1 && v[0] == value
}

func supportsPrefix(h http.Header) bool {
	return exact(h, flowHeader, flowVersion) && exact(h, startHeader, startVersion)
}

// AdvertiseStart describes a supported operation, not a target grant.
func AdvertiseStart(h http.Header) {
	h.Set(flowHeader, flowVersion)
	h.Set(startHeader, startVersion)
}

func IsStart(r *http.Request) bool {
	return r.Method == "POST" && supportsPrefix(r.Header) &&
		r.ContentLength > 0 && r.ContentLength <= MaxPrefix
}

// RememberStreamStart accepts only an authenticated packet grant from
// the shared HTTP/2 pool. The first target must still authenticate its own
// opening. No application bytes are sent before TLS verification.
func (h *PathHistory) RememberStreamStart(i int, r *http.Response) {
	if i < 0 || i >= len(h.startUntil) || i%2 != 1 || r == nil || r.ProtoMajor != 2 ||
		r.StatusCode != http.StatusNoContent || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 ||
		len(r.TLS.VerifiedChains) == 0 || !supportsPrefix(r.Header) {
		return
	}
	h.rememberStart(i)
}

func (c *Client) rememberStart(i int) {
	if c.History == nil {
		return
	}
	c.History.rememberStart(i)
}

func (h *PathHistory) rememberStart(i int) {
	h.mu.Lock()
	h.startUntil[i] = time.Now().Add(startLifetime)
	h.mu.Unlock()
}

// An isolated transport error invalidates an old opening hint. A later
// verified HEAD can immediately qualify the path again. A late failure
// from an older request must not erase a concurrent success.
func (c *Client) forgetStart(i int, sent time.Time) {
	if h := c.History; h != nil {
		h.mu.Lock()
		if !h.startUntil[i].After(sent.Add(startLifetime)) {
			h.startUntil[i] = time.Time{}
			if w := h.live[i/2]; w != nil && w.path == i {
				h.live[i/2] = nil
			}
		}
		h.mu.Unlock()
	}
}

// StartPath returns a recently confirmed path in this device's own pool.
// A hint never replaces certificate verification or gateway authorization.
func (c *Client) StartPath() (int, bool) {
	h := c.History
	if h == nil || c.BlocksOnly {
		return 0, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	first := h.last
	if c.PreferH2 && c.SlowDownloadKbps == 0 && !now.Before(h.quickUntil) && !c.preferBorrowed(now, first) {
		first |= 1
	}
	for _, i := range []int{first, first ^ 1, first ^ 2, first ^ 3} {
		if c.SlowDownloadKbps == 0 && c.usable(i^1) && now.Before(h.startUntil[i^1]) && c.slower(i, now) {
			continue
		}
		if c.usable(i) && (c.usesOpening(i) || now.Before(h.startUntil[i])) && !now.Before(h.until[i]) {
			// Only refine an eligible managed opening at this address.
			// An active transfer cannot grant or restore a capability.
			if c.PreferH2 && c.SlowDownloadKbps == 0 && c.opening == nil {
				j := i ^ 1
				if w := h.live[i/2]; w != nil && w.path == j && now.Before(w.until) &&
					c.usable(j) && c.paths[i].Address == c.paths[j].Address &&
					now.Before(h.startUntil[j]) && !now.Before(h.until[j]) && !c.slower(j, now) {
					return j, true
				}
			}
			return i, true
		}
	}
	return 0, false
}

type firstStream struct {
	path          int
	response      *http.Response
	cancel        context.CancelFunc
	staged        int // undelivered payload already read by the hedge
	trialRTT      time.Duration
	rollbackAfter time.Duration
}

// Authenticate each replacement link normally. An interrupted POST may
// already have delivered its bytes. Fallback uses the same ID and part 0.
func (c *Client) start(parent context.Context, i int, data []byte) error {
	ctx, cancel := context.WithCancel(parent)
	defer func() {
		if c.first == nil {
			cancel()
		}
	}()
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+c.paths[i].Address+"/"+c.id, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(flowHeader, flowVersion)
	req.Header.Set(startHeader, startVersion)
	if c.target != "" {
		req.Header.Set("Exchange-Target", c.target)
	}
	go func() {
		select {
		case <-c.drops[i]:
			cancel()
		case <-ctx.Done():
		}
	}()
	// Until another path confirms a compatible open of this target,
	// keep the full request deadline. Either the timer or HEAD can arrive first.
	sent := time.Now()
	timer := c.watchInterval(i, true, cancel, false, c.timeout)
	c.prefixWatch.Store(timer)
	timer.armPrefix()
	c.attempts.Add(1)
	res, err := c.paths[i].Transport.RoundTrip(req)
	timer.pause()
	c.prefixWatch.Store(nil)
	if err != nil {
		if parent.Err() == nil {
			c.forgetStart(i, sent)
			if timer.fired && timer.interval == c.timeout {
				c.recoverHTTP2(i)
			}
			if timer.fired && timer.interval < c.timeout && c.prefixStandby(i) {
				c.noteSlow(i)
			}
		}
		return err
	}
	if res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || (res.ProtoMajor != 2 && res.ProtoMajor != 3) ||
		res.StatusCode != 200 || !supportsPrefix(res.Header) ||
		(c.target != "" && !exact(res.Header, "Exchange-Connected", "1")) {
		res.Body.Close()
		return errRejected
	}
	c.canAbort[i].Store(res.Header.Get("Exchange-Abort") == "1")
	c.first = &firstStream{path: i, response: res, cancel: cancel}
	c.ready[i].Store(true)
	c.negotiated[i].Store(true)
	c.active.Store(int32(i))
	c.streaming.Store(true)
	if !c.openedAt.IsZero() {
		c.noteOpening(i, res, nil)
	}
	c.rememberStart(i)
	return nil
}

// ConnectPrefix owns ep and sends an already buffered, non-empty first
// chunk. The caller has explicitly accepted deferred connection errors.
func (c *Client) ConnectPrefix(parent context.Context, ep Endpoint, target string, prefix []byte) error {
	if len(prefix) == 0 || len(prefix) > MaxPrefix {
		ep.Close()
		return errors.New("invalid first part size")
	}
	return c.connect(parent, ep, target, nil, prefix)
}

func (c *Client) StartedWithPrefix() bool { return c.started.Load() }

func (c *Client) prefixStandby(i int) bool {
	for j := range c.paths {
		if j != i && c.usable(j) && c.prefixReady[j].Load() {
			return true
		}
	}
	return false
}

// Budget two observed HEAD latencies. Protect a slower but still
// responsive primary, and never extend a shorter caller deadline.
func (w *watchdog) armPrefix() {
	c := w.client
	if c.Stall <= 0 || !c.prefixStandby(w.path) {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.last.IsZero() || w.fired {
		return
	}
	elapsed := time.Since(w.last)
	limit := min(1200*time.Millisecond, c.Stall, max(450*time.Millisecond, 2*elapsed))
	if limit < w.interval {
		w.interval = limit
		w.timer.Reset(limit - elapsed)
	}
}
