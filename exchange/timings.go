package exchange

import (
	"sync/atomic"
	"time"
)

// One download goroutine records these values. A diagnostic snapshot may
// run concurrently. Keep only maxima and counts, never content or IDs.
type flowTimings struct {
	frame, write, credit atomic.Int64
	heartbeats           atomic.Uint64
}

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
