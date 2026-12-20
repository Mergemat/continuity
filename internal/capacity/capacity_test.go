package capacity

import (
	"math"
	"runtime/debug"
	"testing"
	"testing/fstest"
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
		{math.MaxUint64, 79, 1},
		{math.MaxUint64, 80, 2},
		{24<<20 - 1, 1024, 2},
		{1 << 30, 1024, 120},
		{1 << 30, 4096, 128},
		{8 << 30, 8255, 1023},
		{8 << 30, 8256, 1024},
		{math.MaxUint64, math.MaxUint64, 1024},
		{fallbackBytes, math.MaxUint64, 32},
		{math.MaxUint64, fallbackFiles, 24},
	} {
		if got := budget(tc.memory, tc.files); got != tc.want {
			t.Errorf("budget(%d, %d) = %d, want %d", tc.memory, tc.files, got, tc.want)
		}
	}
}

func TestCurrent(t *testing.T) {
	got := Current()
	t.Logf("sessions=%d available=%d descriptors=%d", got, availableMemory(), fileLimit())
	if got < 1 || got > Max {
		t.Fatal("out of range", got)
	}
	const limit = 64 << 20
	old := debug.SetMemoryLimit(limit)
	defer debug.SetMemoryLimit(old)
	if n := Current(); n < 1 || n >= limit/sessionBytes {
		t.Fatalf("expected Go memory in use to reduce the %d-slot allowance, got %d", limit/sessionBytes, n)
	}
	if debug.SetMemoryLimit(-1) != limit {
		t.Fatal("sampling changed the soft memory limit")
	}
}

func TestMemAvailable(t *testing.T) {
	for input, want := range map[string]uint64{
		"MemTotal: 600000 kB\nMemAvailable:  131072 kB\nMemFree: 99 kB": 128 << 20,
		"MemAvailable: 0 kB":                    0,
		"MemAvailable: 18446744073709551615 kB": fallbackBytes,
		"MemAvailable: 42 MB":                   fallbackBytes,
		"MemTotal: 131072 kB":                   fallbackBytes,
		"":                                      fallbackBytes,
	} {
		if got := memAvailable(input); got != want {
			t.Errorf("memAvailable(%q) = %d, want %d", input, got, want)
		}
	}
}

func TestCgroupAvailable(t *testing.T) {
	const groups = "9:cpu:/other\n0::/system.slice/gateway.service\n"
	root := fstest.MapFS{
		"memory.max":                                  {Data: []byte("max\n")},
		"system.slice/memory.max":                     {Data: []byte("536870912\n")},
		"system.slice/memory.current":                 {Data: []byte("469762048\n")},
		"system.slice/gateway.service/memory.max":     {Data: []byte("134217728\n")},
		"system.slice/gateway.service/memory.current": {Data: []byte("16777216\n")},
	}
	check := func(name, membership string, host, want uint64) {
		t.Helper()
		if got := cgroupAvailable(root, membership, host); got != want {
			t.Errorf("%s: got %d bytes, want %d", name, got, want)
		}
	}
	check("parent tighter", groups, 1<<30, 64<<20)
	check("host tighter", groups, 32<<20, 32<<20)
	root["system.slice/memory.max"].Data = []byte("max")
	check("child tighter", groups, 1<<30, 112<<20)
	root["system.slice/gateway.service/memory.current"].Data = []byte("134217729")
	check("over limit", groups, 1<<30, 0)
	delete(root, "system.slice/gateway.service/memory.current")
	check("missing usage", groups, 1<<30, 64<<20)
	check("no v2 controller", "1:cpu:/other", 1<<30, 1<<30)
	check("hidden ancestry", "0::/../../system.slice\n", 1<<30, fallbackBytes)
	root["memory.max"].Data = []byte("134217728")
	root["memory.current"] = &fstest.MapFile{Data: []byte("125829120")}
	check("namespace root", "0::/\n", 1<<30, 8<<20)
	check("unknown membership", "", 1<<30, 8<<20)
	check("outside mount", "0::/../../other\n", 1<<30, 8<<20)
	root["memory.max"].Data = []byte("bad")
	check("malformed bound", "", 1<<30, fallbackBytes)
}

func TestMixedBudget(t *testing.T) {
	for _, b := range []struct {
		slots, exchanges, streams, carriers int
		want                                bool
	}{
		{24, 24, 0, 0, true}, {24, 25, 0, 0, false}, {24, 0, 65, 1, true},
		{24, 0, 76, 1, true}, {24, 0, 77, 1, false}, {24, 1, 72, 1, true},
		{24, 2, 72, 1, false}, {24, 1, 52, 2, true}, {24, 1, 53, 2, false},
		{4, 0, 0, 1, false}, {1, 1, 0, 0, true},
	} {
		if got := Fits(b.slots, b.exchanges, b.streams, b.carriers); got != b.want {
			t.Error(b)
		}
	}
}
