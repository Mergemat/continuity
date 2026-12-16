package exchange

import (
	"sync/atomic"
	"time"
)

// SameTransportWins counts overlapping GETs that recovered on the
// incumbent transport. Recorded only with tracing enabled.
func (c *Client) SameTransportWins() uint64 { return c.timings.sameTransportWins.Load() }

// Keep only maxima and counts, never content or IDs.
type flowTimings struct {
	bulkHeadStarts       atomic.Uint64
	bulkHedges           atomic.Uint64
	speedChecks          atomic.Uint64
	speedWins            atomic.Uint64
	sameTransportWins    atomic.Uint64
	frame, write, credit atomic.Int64
	uploadQueue          atomic.Int64
	heartbeats           atomic.Uint64
	resume               [4]atomic.Int64
}

// UploadQueueWait reports the longest local wait to begin one upload,
// before the request timer starts. It excludes network and response time.
func (c *Client) UploadQueueWait() int64 { return c.timings.uploadQueue.Load() }

// DownloadTimings returns peak wait times in whole milliseconds. An
// interrupted operation contributes its elapsed time up to the failure.
func (c *Client) DownloadTimings() (frame, local, credit int64, heartbeats uint64) {
	d := &c.timings
	return d.frame.Load(), d.write.Load(), d.credit.Load(), d.heartbeats.Load()
}

type flowClock struct {
	since   time.Time
	current *atomic.Int64
}

func (f *flowClock) begin(dst *atomic.Int64) {
	f.current = dst
	f.since = time.Now()
}
func (f *flowClock) finish() {
	if f.current == nil {
		return
	}
	if ms := time.Since(f.since).Milliseconds(); ms > f.current.Load() {
		f.current.Store(ms)
	}
	f.current = nil
}

// ResumeWaits reports the longest successful recovery GET on each path,
// from dispatch through the first complete frame or winning speed
// sample. Exclude initial opens,
// renewals, failed attempts and time spent writing to the local endpoint.
func (c *Client) ResumeWaits() (ms [4]int64) {
	for i := range ms {
		ms[i] = c.timings.resume[i].Load()
	}
	return ms
}

func (c *Client) recordResume(path int, start time.Time) {
	dst := &c.timings.resume[path]
	// Only the winning reader records a duration at each cursor.
	if ms := time.Since(start).Milliseconds(); ms > dst.Load() {
		dst.Store(ms)
	}
}

// BulkHedges counts early reserve requests on sustained slow downloads.
// These requests are included in FrameHedges.
func (c *Client) BulkHedges() uint64 { return c.timings.bulkHedges.Load() }

// SpeedChecks counts comparisons and the subset that changed transports.
// An ordinary retry or a later partial-frame recovery is not a speed win.
func (c *Client) SpeedChecks() (checks, wins uint64) {
	return c.timings.speedChecks.Load(), c.timings.speedWins.Load()
}

// BulkHeadStarts counts opening requests deferred by recent transfer rates.
func (c *Client) BulkHeadStarts() uint64 { return c.timings.bulkHeadStarts.Load() }
