package exchange

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"syscall"
	"time"
)

// PathHistory belongs to one authenticated device and pinned pool.
// Store only the last opening result per configured gateway endpoint.
type routeEvent struct {
	endpoint           string
	start, at          time.Time
	connected, missing bool
}

type routeHistory struct {
	last     [4]routeEvent
	verified [2]time.Time
	slots    chan struct{}
}

// Only a local TCP connect failure counts. Timeouts, refusals, ambiguous
// host errors and TLS or HTTP rejections cannot establish missing routes.
func localNoRoute(err error, endpoint string) bool {
	op, ok := err.(*net.OpError)
	if !ok || op.Op != "dial" || (op.Net != "tcp" && op.Net != "tcp4" && op.Net != "tcp6") || op.Addr == nil || op.Addr.String() != endpoint {
		return false
	}
	s, ok := op.Err.(*os.SyscallError)
	return ok && s.Syscall == "connect" && (s.Err == syscall.ENETUNREACH || s.Err == syscall.ENETDOWN)
}

func (c *Client) noteOpening(i int, res *http.Response, err error) {
	if c.usesOpening(i) {
		return
	}
	e := routeEvent{endpoint: c.paths[i].Address, start: c.openedAt, at: time.Now()}
	e.connected = err == nil && res != nil && c.ready[i].Load() && c.negotiated[i].Load() && validFlow(res) && res.ProtoMajor == 3-i%2 &&
		res.TLS.HandshakeComplete && res.TLS.Version == tls.VersionTLS13
	e.missing = i%2 == 1 && res == nil && localNoRoute(err, e.endpoint)
	h := c.History
	h.mu.Lock()
	if e.connected && e.at.After(h.routes.verified[i/2]) {
		h.routes.verified[i/2] = e.at
	}
	if e.at.After(h.routes.last[i].at) {
		h.routes.last[i] = e
	}
	h.mu.Unlock()
}

// A sibling's observation is a hint, never a grant. Both observations
// must postdate this session's authentication. A newer success on the
// original address vetoes the check. Limit bursts across the whole pool.
func (c *Client) routeSlots(i, j int) chan struct{} {
	h := c.History
	h.mu.Lock()
	defer h.mu.Unlock()
	r := &h.routes
	now := time.Now()
	old, next := r.last[i|1], r.last[j]
	if !old.missing || !next.connected || old.endpoint != c.paths[i].Address || next.endpoint != c.paths[j].Address ||
		!old.start.After(c.established) || !next.start.After(c.established) ||
		now.Sub(old.at) > min(20*time.Second, 2*c.timeout) || now.Sub(next.at) > min(20*time.Second, 2*c.timeout) {
		return nil
	}
	if r.verified[i/2].After(old.at) || r.last[j|1].missing && r.last[j|1].at.After(next.at) {
		return nil
	}
	if r.slots == nil {
		r.slots = make(chan struct{}, 4)
	}
	return r.slots
}

// Hold the proof in the existing frame reader. No write, credit update
// or path selection is allowed before the old request has retired.
func (c *Client) proveRoute(ctx context.Context, j int, by time.Time, credit uint64) (*firstStream, error) {
	first, err := c.resumeFamily(ctx, j, by, credit)
	if err != nil {
		// Known transport failures do not invalidate a returning old route.
		// Treat unknown handshake and authorization errors as terminal.
		if routeFailure(err) || errors.Is(err, context.Canceled) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
			errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE) {
			return nil, err
		}
		return nil, errRejected
	}
	if first != nil {
		b := first.response.Body
		data := trialPayload(b, false)
		if len(data) == 0 {
			first.cancel()
			b.Close()
			return nil, io.ErrUnexpectedEOF
		}
		first.response.Body = bufferedFrame{io.MultiReader(bytes.NewReader(trialFrames(data, false)), b), b}
		first.staged = len(data)
	}
	return first, nil
}

// Only a real cursor recovery may leave a draining HTTP/2 socket.
// Receipts and speculative reads use the original pool.
func (c *Client) replay(i int, r *http.Request) (*http.Response, error) {
	tr := c.route(i).Transport
	if r.Method == http.MethodGet {
		if spare, ok := tr.(interface {
			ResumeFlow(*http.Request, func(*http.Response) bool) (*http.Response, error)
		}); ok {
			return spare.ResumeFlow(r, validFlow)
		}
	}
	return tr.RoundTrip(r)
}

// Only a silent, verified replay can overlap an existing-session GET
// or cumulative receipt. Neither sends application bytes. Keep the old
// request alive until the new one proves a complete frame or receipt.
func (c *Client) recoverRoute(parent context.Context, i int, r *http.Request, cancel context.CancelFunc, credit uint64) (*http.Response, *firstStream, error) {
	j, ok := c.unconfirmedFamily(i)
	if !ok || c.History == nil || c.established.IsZero() {
		res, err := c.replay(i, r)
		return res, nil, err
	}
	by := time.Now().Add(c.timeout)
	ctx, discard := context.WithCancel(parent)
	done := make(chan struct{})
	var claimed atomic.Bool
	var slots chan struct{}
	var selected bool
	var first *firstStream
	var trialErr error
	timer := time.AfterFunc(c.timeout/2, func() {
		defer close(done)
		pool := c.routeSlots(i, j)
		if pool == nil || r.Context().Err() != nil {
			return
		}
		expiry := time.AfterFunc(time.Until(by), discard)
		defer expiry.Stop()
		select {
		case pool <- struct{}{}:
		case <-ctx.Done():
			return
		}
		// Waiters share the original deadline. Recheck the evidence after
		// waiting and leave very short tail budgets to the original request.
		if path, ok := c.unconfirmedFamily(i); !ok || path != j || ctx.Err() != nil || r.Context().Err() != nil ||
			time.Until(by) < min(250*time.Millisecond, c.timeout/8) || c.routeSlots(i, j) == nil {
			<-pool
			return
		}
		slots = pool
		first, trialErr = c.proveRoute(ctx, j, by, credit)
		timely := expiry.Stop() && time.Now().Before(by) && ctx.Err() == nil && r.Context().Err() == nil && c.usable(j)
		selected = timely && (trialErr == nil || errors.Is(trialErr, errRejected)) && claimed.CompareAndSwap(false, true)
		if selected {
			cancel()
		}
	})
	res, err := c.replay(i, r)
	if timer.Stop() {
		discard()
		return res, nil, err
	}
	// An explicit old transport failure can arrive while replacement data
	// is in flight. Finish the one existing check instead of sending a second.
	failed := res == nil && r.Context().Err() == nil && routeFailure(err)
	if !failed && !claimed.Swap(true) {
		discard()
	}
	<-done
	if selected && (failed || err == context.Canceled && res == nil) && trialErr == nil && parent.Err() == nil && c.usable(j) {
		<-slots
		if first != nil {
			stop := first.cancel
			first.cancel = func() { stop(); discard() }
		} else {
			discard()
		}
		return nil, first, nil
	}
	discard()
	if slots != nil {
		// Failed checks spend their slot until the original retry deadline.
		time.AfterFunc(time.Until(by), func() { <-slots })
	}
	if first != nil {
		first.response.Body.Close()
		first.cancel()
	}
	if errors.Is(trialErr, errRejected) {
		if res != nil {
			res.Body.Close()
		}
		return nil, nil, errRejected
	}
	if slots != nil && routeFailure(err) {
		return nil, nil, errors.New("silent retry and alternate failed")
	}
	return res, nil, err
}
