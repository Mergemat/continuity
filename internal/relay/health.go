package relay

import (
	"context"
	"io"
	"net/http"
	"time"
)

const (
	quietDelay         = 3 * time.Second
	establishedTimeout = 12 * time.Second
)

type flowProbe struct {
	started     time.Time
	attempted   bool
	rejected    error
	stopDial    context.CancelFunc
	accelerated bool
	established bool
	lastReply   time.Time
	cancel      context.CancelFunc
	pending     map[*http.Request]struct{}
}

// Only shorten the silent-path window when no established stream would
// be disrupted. Use a gateway round trip, never a destination response.
func (path *flowPathConn) probeWindow() (delay, timeout time.Duration) {
	rtt := time.Duration(path.grantRTT.Load())
	if path.serving.Load() != 0 {
		return quietDelay, establishedTimeout
	}
	if rtt <= 0 || rtt >= 750*time.Millisecond {
		return 3 * time.Second, 5 * time.Second
	}
	return max(time.Second, 4*rtt), min(5*time.Second, max(3*time.Second, 8*rtt))
}

// The session owns the check. A tab closing must not stop recovery for
// other slow OPENs. A fast response only has to stop its own timer.
func (n *Native) openStream(path *flowPathConn, req *http.Request, cancel context.CancelFunc) (*http.Response, error) {
	var finished bool // guarded by path.mu once the timer fires
	delay, timeout := path.probeWindow()
	// A stalled destination still needs its own limit when the gateway
	// answers. Allow the path check to finish first.
	deadline := time.AfterFunc(max(12*time.Second, delay+timeout+3*time.Second), cancel)
	watchdog := time.AfterFunc(delay, func() {
		path.mu.Lock()
		if finished || req.Context().Err() != nil {
			path.mu.Unlock()
			return
		}
		if path.probe != nil {
			path.probe.pending[req] = struct{}{}
			path.mu.Unlock()
			return
		}
		n.startProbeLocked(path, req, timeout)
	})
	res, err := path.h.RoundTrip(req)
	if !deadline.Stop() && err == nil {
		res.Body.Close()
		err = context.DeadlineExceeded
		res = nil
	}
	if !watchdog.Stop() {
		path.mu.Lock()
		finished = true
		if probe := path.probe; probe != nil {
			delete(probe.pending, req)
			path.cancelUnusedProbe()
		}
		path.mu.Unlock()
	}
	return res, err
}

// A cancelled check can finish after a new one has started. Only the
// current check may retire this socket, while there is still a reason to check it.
func (path *flowPathConn) finishProbe(probe *flowProbe, timeout bool) bool {
	path.mu.Lock()
	defer path.mu.Unlock()
	if path.probe != probe {
		return false
	}
	path.probe = nil
	// A different OPEN may have established a working stream while
	// this faster check was outstanding. Preserve that stream.
	if timeout && path.lastReply == probe.lastReply && (!probe.accelerated || path.serving.Load() == 0) {
		if probe.established && path.serving.Load() > 0 {
			return true
		}
		for req := range probe.pending {
			if req.Context().Err() == nil {
				return true
			}
		}
	}
	return false
}

// An OPEN and an established stream can both be waiting on the same
// physical path. Share one authenticated check, independent of the
// lifetime of the first caller. The caller passes ownership of path.mu.
func (n *Native) startProbeLocked(path *flowPathConn, req *http.Request, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(n.flow.ctx, timeout)
	probe := &flowProbe{
		started:     time.Now(),
		accelerated: timeout < establishedTimeout,
		established: req == nil,
		lastReply:   path.lastReply,
		pending:     make(map[*http.Request]struct{}),
		cancel:      cancel,
	}
	if req != nil {
		probe.pending[req] = struct{}{}
	}
	path.probe = probe
	path.mu.Unlock()
	defer cancel()
	err := n.checkGrant(ctx, path)
	if path.finishProbe(probe, err != nil && ctx.Err() == context.DeadlineExceeded) {
		path.h.Close()
	}
}

// Called under path.mu whenever one of the two sources of demand ends.
func (path *flowPathConn) cancelUnusedProbe() {
	if p := path.probe; p != nil && !p.established && len(p.pending) == 0 {
		path.probe = nil
		// A replacement dial belongs to an unsubmitted OPEN. Losing
		// the last old stream must not cancel that separate caller.
		p.cancel()
	}
}

func (path *flowPathConn) leaveStream() {
	if path.serving.Add(-1) != 0 {
		return
	}
	path.mu.Lock()
	defer path.mu.Unlock()
	if path.serving.Load() != 0 {
		return
	}
	if path.quiet != nil {
		path.quiet.Stop()
		path.quiet = nil
	}
	if path.probe != nil {
		path.probe.established = false
		path.cancelUnusedProbe()
	}
}

// Count only application traffic. Health replies and transport control
// frames must never schedule the next check.
type trafficReader struct {
	io.Reader
	owner    *Native
	path     *flowPathConn
	incoming bool
}

func (r trafficReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 {
		r.path.activity(r.owner, r.incoming)
	}
	return n, err
}

// Arm at most one check per burst. Uploads start a watch but cannot keep
// extending its deadline on a one-way outage. Only a response can do so.
func (path *flowPathConn) activity(n *Native, incoming bool) {
	path.mu.Lock()
	defer path.mu.Unlock()
	if path.serving.Load() == 0 {
		return
	}
	if incoming {
		path.repliedLocked()
	}
	if path.quiet != nil {
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(quietDelay, func() {
		path.mu.Lock()
		if path.quiet != timer {
			path.mu.Unlock()
			return
		}
		if remaining := quietDelay - time.Since(path.lastReply); remaining > 0 {
			timer.Reset(remaining)
			path.mu.Unlock()
			return
		}
		path.quiet = nil
		if path.serving.Load() == 0 || n.flow.ctx.Err() != nil {
			path.mu.Unlock()
			return
		}
		if p := path.probe; p != nil {
			if p.accelerated || p.lastReply != path.lastReply {
				// An earlier check cannot make a decision for this burst.
				path.quiet = timer
				timer.Reset(quietDelay)
			} else {
				p.established = true
			}
			path.mu.Unlock()
			return
		}
		n.startProbeLocked(path, nil, establishedTimeout)
	})
	path.quiet = timer
}
