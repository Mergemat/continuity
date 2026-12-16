package exchange

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"time"
)

// Compare two already authenticated routes when the current download
// is making progress too slowly for a silence timeout to help. The
// original stream keeps delivering bytes until its peer proves faster.
// Spend at most one payload GET, never overlapping a partial-frame hedge.
// Neither a slow peer nor a missing one can stall foreground reads.
func (w *watchdog) compareThroughput(estimate time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	c, h := w.client, w.race
	pos := c.received.Load()
	if w.fired || w.comparing || w.last.IsZero() || !h.eligible(pos) || !c.canMove(w.path) ||
		c.frameHedges.Load() != 0 || h.parent.Err() != nil {
		return
	}
	if c.timings.speedChecks.Load() != 0 && (w.retryReceipt == 0 || pos < w.retryReceipt || estimate < time.Second) {
		return
	}
	peer := w.path ^ 1
	if estimate < time.Second && (peer%2 != 1 || !c.canPreview[peer].Load()) {
		return
	}
	now := time.Now()
	// Avoid a burst of concurrent tests on a shared bottleneck.
	history := c.History
	history.mu.Lock()
	if now.Before(history.nextTrial) || now.Before(history.until[peer]) {
		history.mu.Unlock()
		return
	}
	history.nextTrial = now.Add(4 * time.Second)
	history.mu.Unlock()
	ctx, cancel := context.WithCancel(h.parent)
	w.retryReceipt = 0
	h.trialStop = cancel
	w.comparing = true
	c.timings.speedChecks.Add(1)
	go w.fetch(ctx, cancel, peer, pos, now, estimate)
}

// Two transports can share one congested downlink. Starting a second
// download there can queue seconds of duplicates before cancellation
// arrives. First send only a cumulative receipt for bytes already
// delivered. A short round trip permits a comparison, never a handoff.
func (w *watchdog) checkPeer(ctx context.Context, path int, pos uint64, window time.Duration, sent time.Time) (uint64, bool) {
	c := w.client
	budget := min(window/2, 720*time.Millisecond)
	if window < time.Second {
		budget = 390 * time.Millisecond
	}
	probe, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	_, status, err := c.request(probe, path, "POST", "/flow"+partKey(pos), nil, false)
	if err != nil || status != 204 || probe.Err() != nil {
		// A busy peer can miss the short receipt without ever receiving a GET.
		// A later serious slowdown may try one new cumulative cursor under
		// the same pool budget. Never retry rejection or a canceled parent.
		if window < time.Second && status == 0 && probe.Err() == context.DeadlineExceeded &&
			errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			w.mu.Lock()
			w.retryReceipt = pos + 2*paceWindow
			w.mu.Unlock()
		}
		return 0, false
	}
	rtt := time.Since(sent)
	c.confirmCredit(pos)
	// The foreground continued during the receipt. Start the payload
	// race at its latest complete frame or skip it if it has recovered.
	w.mu.Lock()
	defer w.mu.Unlock()
	now := c.received.Load()
	// After a loss, one window can arrive in a burst. If the receipt
	// took at least half a window, let the negotiated preview measure
	// a real lead. A faster recovery still avoids the extra GET.
	progress := now - pos
	slow := progress < paceWindow || (window < time.Second && progress == paceWindow && rtt >= window/2)
	return now, !w.fired && !w.last.IsZero() && c.canMove(w.path) &&
		probe.Err() == nil && slow
}

// A cursor GET over HTTP/2 can take several flights to reach its steady
// rate. Distinguish a late, coalesced flight from a slow stream.
type h2Trial struct {
	start           time.Time
	window, limit   time.Duration
	timer           *time.Timer
	headers, pageBy time.Duration
	shifted         bool
	warmAt          time.Duration
	client          *Client
	cursor          uint64
}

// The receive goroutine never waits for a trial. Once its cancellation
// callback wins, no late or buffered bytes may rearm the trial.
func (p *h2Trial) arm(next time.Duration) bool {
	elapsed := time.Since(p.start)
	if elapsed >= p.limit || elapsed >= next || !p.timer.Stop() {
		return false
	}
	p.limit = next
	p.timer.Reset(next - elapsed)
	return true
}

func trialPayload(r io.Reader, compare bool) []byte {
	return readTrial(r, compare, nil)
}

// The ordinary hedge reads one frame. The usual comparison reads 96 KiB.
// For an HTTP/2 ramp, require one complete frame beyond the second window
// or verified end of stream. This costs at most seven pages in total.
func readTrial(r io.Reader, compare bool, ramp *h2Trial) []byte {
	var header [4]byte
	var data []byte
	var first time.Duration
	goal := paceWindow
	if ramp != nil {
		goal = 2*paceWindow + 1
		if ramp.shifted {
			// The server already has these bytes. Stop after two windows
			// and let receive read any trailing EOF after the handoff.
			goal = previewSample
		}
	}
	if compare {
		data = make([]byte, 0, goal+pageSize-1)
	}
	for i := 0; i < 24 || ramp != nil && i < 49 && len(data) >= paceWindow; i++ {
		if _, err := io.ReadFull(r, header[:]); err != nil {
			return nil
		}
		n := binary.BigEndian.Uint32(header[:])
		if compare && n == endFrame && len(data) >= pageSize {
			return data
		}
		if n == 0 || n > pageSize {
			return nil
		}
		start := len(data)
		data = append(data, make([]byte, int(n))...)
		if ramp != nil {
			// Measure the first flight from its first payload byte. HTTP/2
			// can coalesce a full frame well after the response headers.
			for _, edge := range [...]int{1, 6 << 10, pageSize, 2 * pageSize} {
				if start >= edge || len(data) < edge {
					continue
				}
				if _, err := io.ReadFull(r, data[start:edge]); err != nil {
					return nil
				}
				start = edge
				deadline := min(4*ramp.window/3, 1500*time.Millisecond)
				switch edge {
				case 1:
					first = time.Since(ramp.start)
					continue
				case 6 << 10:
					// A prompt first flight may be split. A late one
					// must deliver the rest of its page in a burst.
					burst := min(75*time.Millisecond, ramp.window/20)
					if time.Since(ramp.start) <= ramp.headers+burst {
						continue
					}
					deadline = max(ramp.pageBy, first+burst)
					if deadline >= ramp.limit {
						continue
					}
				case 2 * pageSize:
					ramp.warmAt = time.Since(ramp.start)
				case pageSize:
					elapsed := time.Since(ramp.start)
					gap := ramp.window / 3
					// After a late page, require the next within one RTT.
					if elapsed > ramp.pageBy {
						gap = min(gap, ramp.headers)
					}
					deadline = min(deadline, elapsed+gap)
				}
				if !ramp.arm(deadline) {
					return nil
				}
			}
		}
		if _, err := io.ReadFull(r, data[start:]); err != nil {
			return nil
		}
		if ramp != nil && start < paceWindow && len(data) >= paceWindow {
			// Skip a second sample if the foreground has recovered.
			elapsed := time.Since(ramp.start)
			progress := max(ramp.cursor, ramp.client.received.Load()) - ramp.cursor
			if progress >= 4*paceWindow/3 || (progress >= paceWindow && elapsed < 4*ramp.window/5) {
				return nil
			}
			// Only a lead at 96 KiB can earn extra round trips.
			next := min(4*ramp.window/3, elapsed+500*time.Millisecond)
			if progress < paceWindow {
				next = max(next, elapsed+min(3*ramp.headers, 800*time.Millisecond))
			}
			if !ramp.arm(min(2*time.Second, next)) {
				return nil
			}
		}
		if !compare || len(data) >= goal {
			return data
		}
	}
	return nil
}

// The gateway's boundaries need not match a foreground frame. Reframe
// just the undelivered suffix for receive's ordinary commit path.
func trialFrames(data []byte, ended bool) []byte {
	out := make([]byte, 0, len(data)+4*((len(data)+pageSize-1)/pageSize+1))
	for len(data) > 0 {
		count := min(len(data), pageSize)
		out = binary.BigEndian.AppendUint32(out, uint32(count))
		out = append(out, data[:count]...)
		data = data[count:]
	}
	if ended {
		out = binary.BigEndian.AppendUint32(out, endFrame)
	}
	return out
}

// Estimate three receipt round trips at the faster of the last two
// windows, rounded down to whole pages. The gap is never acknowledged
// on behalf of the preview, even when the peer is faster.
func previewOffset(rtt, window time.Duration) uint64 {
	pages := 3 * rtt * (paceWindow / pageSize) / window
	return uint64(min(maxOffset/pageSize, max(1, pages))) * pageSize
}

// Ignore the first two pages of startup, then require a 25% speed advantage
// over the previous route. The live lead check must pass as well.
func (p *h2Trial) faster(size int, measured, elapsed time.Duration) bool {
	if size < previewSample || p.warmAt == 0 || elapsed < p.warmAt {
		return false
	}
	budget := measured * time.Duration(size-2*pageSize) / paceWindow
	return (elapsed-p.warmAt)*5 <= 4*budget
}

// Only the preview waits. The receive loop signals after a complete local
// write. The comparison deadline and the foreground's lifetime both bound it.
func (w *watchdog) waitForCursor(ctx context.Context, cursor uint64) bool {
	w.mu.Lock()
	if w.fired || ctx.Err() != nil {
		w.mu.Unlock()
		return false
	}
	if w.client.received.Load() >= cursor {
		w.mu.Unlock()
		return true
	}
	done := make(chan struct{})
	w.caughtUp, w.untilCursor = done, cursor
	w.mu.Unlock()
	select {
	case <-done:
		return true
	case <-ctx.Done():
		w.mu.Lock()
		w.caughtUp = nil
		w.mu.Unlock()
		return false
	}
}
