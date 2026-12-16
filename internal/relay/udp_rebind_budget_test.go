package relay

import (
	"testing"
	"time"
)

func TestUDPResumeBudget(t *testing.T) {
	start := time.Unix(1, 0)
	for _, pool := range []*udpPool{nil, {}} {
		var b udpResumeBudget
		for i := range 6 {
			if !b.allow(pool, ClientConfig{}, start.Add(time.Duration(i)*time.Second)) {
				t.Fatalf("early limit on attempt %d", i+1)
			}
		}
		if b.allow(pool, ClientConfig{}, start.Add(time.Minute)) {
			t.Fatal("premature expiry")
		}
		now := start.Add(time.Minute + time.Nanosecond)
		if !b.allow(pool, ClientConfig{}, now) || b.allow(pool, ClientConfig{}, now) {
			t.Fatal("expected exactly one expired attempt")
		}
	}
}
