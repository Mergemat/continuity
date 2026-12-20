package capacity

import (
	"testing"
	"testing/fstest"
)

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
