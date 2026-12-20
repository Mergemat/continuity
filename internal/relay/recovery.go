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

// Only a new, unsubmitted OPEN can trigger replacement. The caller
// holds f.gate so a burst of requests shares one decision. The health
// check and existing traffic never need the gate to report progress.
func (n *Native) recoverStall(ctx context.Context) error {
	f := n.flow
	old := f.live
	// An unanswered first OPEN owns the socket even before it is
	// serving a stream. Keep it on the original path through release.
	if f.draining != nil || old.users == 0 {
		return nil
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
