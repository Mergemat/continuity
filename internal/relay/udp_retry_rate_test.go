package relay

import (
	"fmt"
	"os"
	"testing"
	"testing/synctest"
)

// UDP_RETRY_RATE=1 go test -count=1 -v -run '^TestUDPRetryRate$' ./internal/relay
// Keep the exact original loss mask and plain wire-byte cost across all
// rates. The history must span at least the RTT plus feedback delay to
// replay a gap while more originals are arriving.
func TestUDPRetryRate(t *testing.T) {
	if os.Getenv("UDP_RETRY_RATE") != "1" {
		t.Skip("set UDP_RETRY_RATE=1 for the seeded retry history sweep")
	}
	in := retryLossPackets()
	payloadBytes, header := 0, len(udpHeader(nil, testTarget))
	for _, p := range in {
		payloadBytes += len(p) - header
	}
	for _, trace := range retryLossTraces() {
		t.Run(trace.name, func(t *testing.T) {
			var baseline lossBaseline
			synctest.Test(t, func(t *testing.T) { trace.compareRetry(t, in, "plain", 0, 5, 200, &baseline) })
			for _, rtt := range []int{400, 700} {
				for _, spacing := range []int{1, 2, 3, 5, 10} {
					mbps := 8 * float64(payloadBytes) / float64(len(in)*spacing*1000)
					name := fmt.Sprintf("rtt_ms=%d/spacing_ms=%d/payload_mbps=%.2f", rtt, spacing, mbps)
					t.Run(name, func(t *testing.T) {
						synctest.Test(t, func(t *testing.T) { trace.compareRetry(t, in, "retry", 0, spacing, rtt/2, &baseline) })
					})
				}
			}
		})
	}
}
