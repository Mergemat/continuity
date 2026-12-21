package relay

import (
	"context"
	"net"
	"time"
)

const recoveryBudget = 3 * time.Second

func (path *flowPathConn) repliedLocked() {
	path.lastReply = time.Now()
	if p := path.probe; p != nil && p.stopDial != nil {
		p.stopDial()
	}
}

type deliverySample struct {
	received, reordered uint64
	valid               bool
}

// Compare only the traffic observed during this stream. Concurrent
// streams share the same gateway socket. Old losses cannot displace
// a healthy connection and old successes cannot hide a new stall.
func (end deliverySample) impairedSince(start deliverySample) bool {
	if !start.valid || !end.valid || end.received < start.received || end.reordered < start.reordered {
		return false
	}
	received := end.received - start.received
	return received >= 128<<10 && end.reordered-start.reordered > received/2
}

func (path *flowPathConn) noteDelivery(before deliverySample, elapsed time.Duration) {
	if !before.valid || elapsed < recoveryBudget/2 || elapsed >= sessionIdle || !path.delivery().impairedSince(before) {
		return
	}
	path.mu.Lock()
	path.slowAt = time.Now()
	path.mu.Unlock()
}

// Only a new, unsubmitted OPEN can trigger replacement. The caller
// holds f.gate so a burst of requests shares one decision. The health
// check and existing traffic never need the gate to report progress.
func (n *Native) recoverStall(ctx context.Context) error {
	f := n.flow
	old := f.live
	// An unanswered first OPEN owns the socket even before it is
	// serving a stream. Keep it on the original path through release.
	if f.draining != nil {
		return nil
	}
	if old.users == 0 || old.users == 1 && old.activeSlow.Load() != nil {
		if old.checks != 0 {
			return nil
		}
		return n.refreshSlowPath(ctx, old)
	}
	old.mu.Lock()
	p := old.probe
	if p == nil || p.lastReply != old.lastReply ||
		time.Since(p.started) < min(recoveryBudget, max(time.Second, 3*time.Duration(old.grantRTT.Load()))) {
		old.mu.Unlock()
		return nil
	}
	if p.attempted {
		err := p.rejected
		old.mu.Unlock()
		return err
	}
	dial, cancel := context.WithTimeout(ctx, recoveryBudget)
	p.attempted = true
	p.stopDial = cancel
	old.mu.Unlock()

	stop := context.AfterFunc(f.ctx, cancel)
	fresh, err := n.dialFlow(dial, f.addresses[0])
	stop()
	defer cancel()

	// A probe timeout can retire the old socket while TLS is in progress.
	// Only a reply or withdrawal of demand makes the candidate obsolete.
	old.mu.Lock()
	p.stopDial = nil
	obsolete := dial.Err() == context.Canceled || old.lastReply != p.lastReply
	switch {
	case ctx.Err() != nil:
		p.attempted = false
		err = ctx.Err()
	case f.ctx.Err() != nil:
		err = net.ErrClosed
	case obsolete || pathUnavailable(err):
		// The original grant is still valid. A timeout on both sockets
		// can be a brief interruption of the entire uplink.
		err = nil
	case err != nil:
		// Do not let queued callers bypass a rejected handshake or grant.
		p.rejected = err
	default:
		f.live, f.draining = fresh, old
		fresh = nil
	}
	old.mu.Unlock()
	if fresh != nil {
		fresh.h.Close()
	}
	return err
}

// A resumed original connection belongs to its existing streams only.
// Pending OPENs also own a reference, including before response headers.
func (f *flowClient) releasePath(path *flowPathConn) {
	f.gate <- struct{}{}
	defer func() { <-f.gate }()
	path.users--
	if path.users == 0 && path == f.draining {
		f.draining = nil
		path.h.Close()
	}
}

// Only an unsubmitted destination can use a replacement session. The
// caller owns f.gate. Keep the authenticated original if the candidate
// times out, and never retry a destination or relax admission checks.
func (n *Native) refreshSlowPath(ctx context.Context, old *flowPathConn) error {
	f := n.flow
	old.mu.Lock()
	failed := old.slowAt
	if old.users == 0 {
		old.slowAt = time.Time{}
	} else {
		// A past failure cannot displace an active connection. Require
		// a current owner with sustained slow delivery on both paths.
		r := old.activeSlow.Swap(nil)
		if old.probe != nil || r == nil {
			old.mu.Unlock()
			return nil
		}
		failed = r.reportedAt
	}
	old.mu.Unlock()
	if failed.IsZero() || time.Since(failed) >= sessionIdle || time.Now().Before(f.refreshAfter) {
		return nil
	}
	f.refreshAfter = time.Now().Add(2 * sessionIdle)
	dial, cancel := context.WithTimeout(ctx, recoveryBudget/2)
	defer cancel()
	stop := context.AfterFunc(f.ctx, cancel)
	defer stop()
	fresh, err := n.dialFlow(dial, f.addresses[0])
	if ctx.Err() != nil || f.ctx.Err() != nil {
		if fresh != nil {
			fresh.h.Close()
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return net.ErrClosed
	}
	if err != nil {
		if pathUnavailable(err) {
			// No replacement was installed. A new slow failure can
			// justify another attempt after one full quiet interval.
			f.refreshAfter = time.Now().Add(sessionIdle)
			return nil
		}
		return err
	}
	f.live = fresh
	if old.users == 0 {
		old.h.Close()
	} else {
		f.draining = old
	}
	return nil
}
