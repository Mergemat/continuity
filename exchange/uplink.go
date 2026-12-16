package exchange

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"syscall"
	"time"
)

// Uplink supplies a complete replacement for an existing device's
// transports after an authenticated network change. Publish an immutable
// value only after checking the same gateway, identity and port grant.
// Pairs are ordered by IP preference and within each pair by HTTP/3,
// HTTP/2. Preferred indexes the path that proved the replacement works.
type Uplink struct {
	Paths     []Path
	Preferred int
	// Closed after a successor is published or the controller stops.
	Retired <-chan struct{}
}

// FollowUplink installs a device-local source before Connect. It returns
// nil until the first change and a distinct immutable value on each
// subsequent change. Only paths with the original authority and protocol
// can be used. The owner retires old sockets after publication.
// A nil retired channel disables waiting for the first publication.
func (c *Client) FollowUplink(source func() *Uplink, retired <-chan struct{}) {
	c.uplink, c.retired = source, retired
}

const uplinkGrace = 6 * time.Second

// A route can disappear just before the OS reports a network change.
// Only after exhausting ordinary recovery, allow a confirmed session to
// wait for a checked successor. No packet, target dial, or timer loop is
// needed while the replacement is being authenticated. Denials are final.
func (c *Client) awaitUplink(ctx context.Context, prev *Uplink, err error, by time.Time) (*Uplink, int) {
	if c.uplink == nil || !c.Streaming() || c.target == "" || ctx.Err() != nil || errors.Is(err, errRejected) {
		return nil, -1
	}
	if u, i := c.changed(); u != nil && u != prev {
		return u, i
	}
	retired := c.retired
	if prev != nil {
		retired = prev.Retired
	}
	if retired == nil || !uplinkLoss(err) {
		return nil, -1
	}
	wait := min(c.timeout, uplinkGrace)
	if !by.IsZero() {
		wait = min(wait, time.Until(by))
	}
	if wait <= 0 {
		return nil, -1
	}
	select {
	case <-ctx.Done():
	case <-time.After(wait):
	case <-retired:
		if u, i := c.changed(); u != nil && u != prev && ctx.Err() == nil {
			return u, i
		}
	}
	return nil, -1
}

func uplinkLoss(err error) bool {
	return routeFailure(err) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)
}

func (c *Client) pairedUplink(u *Uplink, j int) bool {
	p := u.Paths[u.Preferred^1]
	return p.Transport != nil && p.Address == c.paths[j].Address && p.Address == c.paths[j^1].Address
}

// The preferred carrier returned valid headers but never a complete
// frame. Its same-carrier retry has also failed. Spend only the remaining
// publication grace proving one frame at the same cursor, without a HEAD.
// If the peer already failed before headers, it is not a fresh reserve.
func (c *Client) proveUplinkPeer(ctx context.Context, path int, by time.Time) (*firstStream, error) {
	u, j := c.changed()
	peer := path ^ 1
	if u == nil || j != path || u != c.attached.Load() || u.Retired == nil ||
		!c.pairedUplink(u, j) || !c.usable(peer) || !c.ready[peer].Load() || !c.compatible(peer) || !time.Now().Before(by) {
		return nil, nil
	}
	first, err := c.resumeFamily(ctx, peer, by, 0)
	if err != nil {
		var cert *tls.CertificateVerificationError
		if errors.As(err, &cert) {
			return nil, errRejected
		}
		return nil, err
	}
	body := first.response.Body
	expire := time.AfterFunc(time.Until(by), first.cancel)
	frame, err := uplinkFrame(body)
	cur, _ := c.changed()
	if !expire.Stop() || err != nil || !time.Now().Before(by) || ctx.Err() != nil || !c.usable(peer) || cur != u {
		first.cancel()
		body.Close()
		return nil, err
	}
	first.response.Body = bufferedFrame{io.MultiReader(bytes.NewReader(frame), body), body}
	first.staged = len(frame) - 4
	return first, nil
}

// Neither headers nor a heartbeat prove what comes next at this offset.
// Preserve a clean half-close even if the last payload arrived before
// the move. The gateway emits at most one heartbeat every two seconds.
func uplinkFrame(body io.Reader) ([]byte, error) {
	var header [4]byte
	for range 1 + uplinkGrace/(2*time.Second) {
		if _, err := io.ReadFull(body, header[:]); err != nil {
			return nil, err
		}
		n := binary.BigEndian.Uint32(header[:])
		switch n {
		case 0:
			continue
		case endFrame:
			return header[:], nil
		case rotateFrame:
			return nil, errRotate
		}
		if n > pageSize {
			return nil, errRejected
		}
		frame := make([]byte, 4+n)
		copy(frame, header[:])
		if _, err := io.ReadFull(body, frame[4:]); err != nil {
			return nil, err
		}
		return frame, nil
	}
	return nil, io.ErrNoProgress
}

func (c *Client) changed() (*Uplink, int) {
	if c.uplink == nil || !c.Streaming() || c.target == "" {
		return nil, -1
	}
	u := c.uplink()
	if u == nil || len(u.Paths) != len(c.paths) || u.Preferred < 0 || u.Preferred >= len(c.paths) {
		return nil, -1
	}
	p := u.Paths[u.Preferred]
	if p.Transport != nil {
		for i := u.Preferred % 2; i < len(c.paths); i += 2 {
			if p.Address == c.paths[i].Address && c.usable(i) {
				return u, i
			}
		}
	}
	return nil, -1
}

// Match by literal authority. A family reversal must not change path
// indices or redirect a request to a different IP, port or transport.
func (c *Client) route(i int) Path {
	p := c.paths[i]
	if c.uplink != nil {
		if u, _ := c.changed(); u != nil {
			for j := i % 2; j < len(u.Paths); j += 2 {
				if q := u.Paths[j]; q.Address == p.Address && q.Transport != nil {
					return q
				}
			}
		}
	}
	return p
}

// A quiet upstream can leave a cursor GET waiting for headers while
// the user moves again. Follow a newly published uplink within the
// original response deadline. A denial is final even during retirement.
func (c *Client) reattach(ctx context.Context, u *Uplink, j int) (*firstStream, error) {
	by := time.Now().Add(c.timeout)
	for {
		first, err := c.resumeUplink(ctx, u, j, by)
		if err == nil {
			c.adoptFamily(first.path)
			// Serialize this pair with the retry receipt's compare-and-swap.
			// No callback or network operation runs while holding the lock.
			c.moveWait.mu.Lock()
			c.active.Store(int32(first.path))
			c.attached.Store(u)
			c.moveWait.mu.Unlock()
			c.moveWait.wake(false)
			return first, nil
		}
		if errors.Is(err, errRejected) || ctx.Err() != nil || !time.Now().Before(by) {
			return nil, err
		}
		next, i := c.changed()
		if next == nil || next == u {
			return nil, err
		}
		u, j = next, i
	}
}

// A packet grant proves only one carrier at Prepare time. If it fails
// before returning cursor headers, try the other carrier at the same
// literal authority once. Both GETs use the same cursor and deadline.
// A new publication belongs to the outer handover loop.
func (c *Client) resumeUplink(ctx context.Context, u *Uplink, j int, by time.Time) (*firstStream, error) {
	// Keep both attempts within the original deadline. A previously
	// confirmed carrier gets the usual stall cutoff. When that opening
	// never finished, reserve just the final stall interval for one
	// bodyless GET. Its response must prove the cursor before any write.
	// Leave short deadlines intact after successive network changes.
	other := j ^ 1
	paired := c.pairedUplink(u, j)
	firstBy := by
	if paired && c.Stall > 0 && c.usable(other) {
		now := time.Now()
		if by.Sub(now)/2 >= c.Stall {
			switch {
			case !c.ready[other].Load():
				firstBy = by.Add(-c.Stall)
			case c.compatible(other):
				firstBy = now.Add(c.Stall)
			}
		}
	}
	first, err := c.resumeFamily(ctx, j, firstBy, 0)
	var cert *tls.CertificateVerificationError
	if err == nil || errors.Is(err, errRejected) || errors.As(err, &cert) || ctx.Err() != nil || !time.Now().Before(by) {
		return first, err
	}
	if cur, path := c.changed(); cur != u || path != j {
		return nil, err
	}
	if !paired || !c.usable(other) || c.ready[other].Load() && !c.compatible(other) {
		return nil, err
	}
	return c.resumeFamily(ctx, other, by, 0)
}

// A failed PUT can otherwise exhaust its old routes before the fresh
// cursor GET verifies the only remaining carrier. Share that result with
// pending writers. Never send an additional PUT or wait past its deadline.
type uplinkWait struct {
	mu    sync.Mutex
	ready chan struct{}
	done  bool
}

func (w *uplinkWait) wake(done bool) {
	w.mu.Lock()
	w.done = done
	if w.ready != nil {
		close(w.ready)
		w.ready = nil
	}
	w.mu.Unlock()
}

func (c *Client) waitForCursor(ctx context.Context, u *Uplink, i int, by time.Time) bool {
	prior := c.attached.Load()
	if c.ready[i^1].Load() || prior == u {
		return true
	}
	if cur, j := c.changed(); cur != u || j != i {
		return true
	}
	w := &c.moveWait
	w.mu.Lock()
	if w.done || c.attached.Load() != prior {
		w.mu.Unlock()
		return true
	}
	if w.ready == nil {
		w.ready = make(chan struct{})
	}
	ready := w.ready
	w.mu.Unlock()
	select {
	case <-ctx.Done():
		return false
	case <-time.After(time.Until(by)):
		return ctx.Err() == nil
	case <-ready:
		return ctx.Err() == nil && c.attached.Load() != prior
	}
}
