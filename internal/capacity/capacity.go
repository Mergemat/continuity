// Package capacity estimates a session budget from local resource limits.
package capacity

import "runtime/metrics"

// Max bounds allocations even on hosts with unlimited resource limits.
const Max = 1024

const (
	// Allow 4 MiB of working memory per session and leave half in reserve.
	sessionBytes = 8 << 20
	// When a resource cannot be queried, assume a small host.
	fallbackBytes = 256 << 20
	fallbackFiles = 256
)

// Current returns a snapshot in [1, Max]. Sample it at startup or periodically,
// outside the packet path. It never changes a system or runtime limit.
func Current() int {
	samples := []metrics.Sample{
		{Name: "/gc/gomemlimit:bytes"},
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	metrics.Read(samples)
	// Go counts mapped memory less the heap pages returned to the OS.
	used := remaining(samples[1].Value.Uint64(), samples[2].Value.Uint64())
	goFree := remaining(samples[0].Value.Uint64(), used)
	return budget(min(availableMemory(), goFree), fileLimit())
}

func remaining(limit, used uint64) uint64 { return limit - min(limit, used) }

func budget(memory, files uint64) int {
	// Keep 64 descriptors for listeners, logging, management and other work.
	return int(max(1, min(Max, memory/sessionBytes, remaining(files, 64)/8)))
}

// Fits prices mixed workloads in quarters of an 8 MiB / eight-descriptor
// slot. Each Session reserves 32 MiB for its inbox and another 8 MiB for
// recovery, framing and transport. Allow 2 MiB and two descriptors per
// proxied TCP or UDP socket on top of these shared costs. These estimates
// are deliberately conservative for descriptors. No storage is preallocated.
func Fits(slots, exchanges, flows, sessions int) bool {
	return 4*exchanges+flows+20*sessions <= 4*slots
}
