package relay

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestWarmRecordOpenWatch(t *testing.T) {
	const ms = time.Millisecond
	for _, tc := range []struct {
		name       string
		adaptive   time.Duration
		progressed bool
		expected   time.Duration
	}{
		{"silent", 550 * ms, false, 550 * ms},
		{"highRTT", 1800 * ms, false, 1800 * ms},
		{"jitter", 4 * time.Second, false, 3 * time.Second},
		{"slowResponse", 550 * ms, true, 3 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				parent, stop := context.WithTimeout(t.Context(), 3*time.Second)
				defer stop()
				start := time.Now()
				ctx, cancel := watchWarmOpen(parent, tc.adaptive, func() bool { return tc.progressed })
				defer cancel()
				<-ctx.Done()
				if got := time.Since(start); got != tc.expected || context.Cause(ctx) != context.DeadlineExceeded {
					t.Fatalf("got %v after %v, want timeout after %v", context.Cause(ctx), got, tc.expected)
				}
			})
		})
	}
	synctest.Test(t, func(t *testing.T) {
		parent, cancel := context.WithCancel(t.Context())
		ctx, stop := watchWarmOpen(parent, 550*ms, func() bool { return false })
		defer stop()
		cancel()
		<-ctx.Done()
		if context.Cause(ctx) != context.Canceled {
			t.Fatal(context.Cause(ctx))
		}
	})
}
