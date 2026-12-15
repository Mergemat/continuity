package relay

import (
	"context"
	"encoding/json"
	"io"
	"sync"
	"time"
)

// One owner reads a destination socket at a time. Keep the kernel drop
// baseline with that socket across logging windows and session handovers.
type udpMetadata struct {
	timestamped, overflow bool
	last                  uint32
}

type udpReadSample struct {
	age            time.Duration
	known, tracked bool
	dropped        uint32
}

// GatewayUDPStats aggregates all gateway UDP traffic without retaining errors,
// identities or destinations. Its zero value is ready for concurrent use.
// A nil receiver disables collection.
type GatewayUDPStats struct {
	mu     sync.Mutex
	window gatewayUDPWindow
}

type gatewayUDPWindow struct {
	GatewayUDP             bool      `json:"gatewayUDP"`
	Timestamp              time.Time `json:"timestamp"`
	IntervalMs             int64     `json:"intervalMs"`
	Forwards               uint64    `json:"forwards"`
	ForwardErrors          uint64    `json:"forwardErrors"`
	Received               uint64    `json:"received"`
	DropTrackedReads       uint64    `json:"dropTrackedReads"`
	SocketDrops            uint64    `json:"socketDrops"`
	AgedSamples            uint64    `json:"agedSamples"`
	MaxQueueAgeMs          int64     `json:"maxQueueAgeMs"`
	QueueAgeAtLeast100Ms   uint64    `json:"queueAgeAtLeast100Ms"`
	QueueAgeAtLeast1s      uint64    `json:"queueAgeAtLeast1s"`
	Submissions            uint64    `json:"submissions"`
	SubmitErrors           uint64    `json:"submitErrors"`
	MaxSubmitWaitMs        int64     `json:"maxSubmitWaitMs"`
	SubmitWaitAtLeast100Ms uint64    `json:"submitWaitAtLeast100Ms"`
	SubmitWaitAtLeast1s    uint64    `json:"submitWaitAtLeast1s"`
	Handovers              uint64    `json:"handovers"`
}

// Forward counts an attempted write to a destination, including failures.
func (s *GatewayUDPStats) Forward(err error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.window.Forwards++
	if err != nil {
		s.window.ForwardErrors++
	}
	s.mu.Unlock()
}

// received counts a reply from a destination. Only usable socket timestamps
// contribute to the queue age measurements.
func (s *GatewayUDPStats) received(sample udpReadSample) {
	if s == nil {
		return
	}
	s.mu.Lock()
	w := &s.window
	w.Received++
	if sample.tracked {
		w.DropTrackedReads++
		w.SocketDrops += uint64(sample.dropped)
	}
	if age := sample.age; sample.known && age >= 0 {
		w.AgedSamples++
		w.MaxQueueAgeMs = max(w.MaxQueueAgeMs, age.Milliseconds())
		if age >= 100*time.Millisecond {
			w.QueueAgeAtLeast100Ms++
		}
		if age >= time.Second {
			w.QueueAgeAtLeast1s++
		}
	}
	s.mu.Unlock()
}

// Submitted measures a reply submission to the client transport, including
// failed attempts. Completion does not imply delivery.
func (s *GatewayUDPStats) Submitted(wait time.Duration, err error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	w := &s.window
	w.Submissions++
	if err != nil {
		w.SubmitErrors++
	}
	w.MaxSubmitWaitMs = max(w.MaxSubmitWaitMs, wait.Milliseconds())
	if wait >= 100*time.Millisecond {
		w.SubmitWaitAtLeast100Ms++
	}
	if wait >= time.Second {
		w.SubmitWaitAtLeast1s++
	}
	s.mu.Unlock()
}

// Handover counts a successful association resume.
func (s *GatewayUDPStats) Handover() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.window.Handovers++
	s.mu.Unlock()
}

// WriteToLog is the single consumer. It emits one JSON line per nonempty
// window and flushes the final partial window when ctx is canceled.
func (s *GatewayUDPStats) WriteToLog(ctx context.Context, w io.Writer, interval time.Duration) {
	if s == nil || w == nil || interval <= 0 {
		return
	}
	start := time.Now()
	flush := func() {
		s.mu.Lock()
		// A slow writer can delay a tick. Measure the actual window boundary.
		now, window := time.Now(), s.window
		s.window = gatewayUDPWindow{}
		s.mu.Unlock()

		elapsed := now.Sub(start)
		start = now
		if window == (gatewayUDPWindow{}) {
			return
		}
		window.GatewayUDP = true
		window.Timestamp = now.UTC()
		window.IntervalMs = elapsed.Milliseconds()
		// Encoders remember write errors. A failed window must not disable
		// subsequent reports or hold up any packet handlers.
		_ = json.NewEncoder(w).Encode(window)
	}
	defer flush()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			flush()
		}
	}
}
