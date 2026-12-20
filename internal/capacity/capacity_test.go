package capacity

import (
	"math"
	"runtime/debug"
	"testing"
)

func TestBudget(t *testing.T) {
	for _, tc := range []struct {
		memory, files uint64
		want          int
	}{
		{0, math.MaxUint64, 1},
		{math.MaxUint64, 0, 1},
		{math.MaxUint64, 63, 1},
		{math.MaxUint64, 64, 1},
		{math.MaxUint64, 67, 1},
		{math.MaxUint64, 68, 2},
		{6<<20 - 1, 1024, 2},
		{1 << 30, 1024, 480},
		{1 << 30, 4096, 512},
		{8 << 30, 2111, 1023},
		{8 << 30, 2112, 1024},
		{math.MaxUint64, math.MaxUint64, 1024},
		{fallbackBytes, math.MaxUint64, 128},
		{math.MaxUint64, fallbackFiles, 96},
	} {
		if got := budget(tc.memory, tc.files); got != tc.want {
			t.Errorf("budget(%d, %d) = %d, want %d", tc.memory, tc.files, got, tc.want)
		}
	}
}

func TestCurrent(t *testing.T) {
	got := Current()
	t.Logf("flows=%d available=%d descriptors=%d", got, availableMemory(), fileLimit())
	if got < 1 || got > Max {
		t.Fatal("out of range", got)
	}
	const limit = 64 << 20
	old := debug.SetMemoryLimit(limit)
	defer debug.SetMemoryLimit(old)
	if n := Current(); n < 1 || n >= limit/flowBytes {
		t.Fatalf("expected Go memory in use to reduce the %d-slot allowance, got %d", limit/flowBytes, n)
	}
	if debug.SetMemoryLimit(-1) != limit {
		t.Fatal("sampling changed the soft memory limit")
	}
}
