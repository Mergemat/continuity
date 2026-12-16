package exchange

import (
	"context"
	"encoding/binary"
	"io"
	"time"
)

// Compare two already authenticated routes when the current download
// is making progress too slowly for a silence timeout to help. The
// original stream keeps delivering bytes until its peer proves faster.
// Try at most once, and never overlap an ordinary partial-frame hedge.
// Neither a slow peer nor a missing one can stall foreground reads.
func (w *watchdog) compareThroughput(estimate time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	c, h := w.client, w.race
	pos := c.received.Load()
	if w.fired || w.last.IsZero() || !h.eligible(pos) || c.frameHedges.Load() != 0 || !c.canMove(w.path) {
		return
	}
	peer := w.path ^ 1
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
	h.trialStop = cancel
	w.comparing = true
	c.frameHedges.Add(1)
	c.timings.bulkHedges.Add(1)
	c.timings.speedChecks.Add(1)
	go w.fetch(ctx, cancel, peer, pos, now, estimate)
}

// A cursor GET over HTTP/2 can take several flights to reach its steady
// rate. Distinguish a late, coalesced flight from a slow stream.
type h2Trial struct {
	start           time.Time
	window, limit   time.Duration
	timer           *time.Timer
	headers, pageBy time.Duration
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
			progress := ramp.client.received.Load() - ramp.cursor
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
