package capacity

import (
	"errors"
	"io/fs"
	"math"
	"path"
	"strconv"
	"strings"
)

func memAvailable(info string) uint64 {
	for line := range strings.SplitSeq(info, "\n") {
		value, ok := strings.CutPrefix(line, "MemAvailable:")
		if !ok {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) != 2 || fields[1] != "kB" {
			break
		}
		n, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || n > math.MaxUint64/1024 {
			break
		}
		return n * 1024
	}
	return fallbackBytes
}

// A cgroup v2 limit may be inherited. Each ancestor's usage includes siblings,
// so subtract usage at that level before choosing the tightest budget.
func cgroupAvailable(root fs.FS, groups string, available uint64) uint64 {
	dir := "."
	for line := range strings.SplitSeq(groups, "\n") {
		if name, ok := strings.CutPrefix(line, "0::/"); ok {
			if fs.ValidPath(name) {
				dir = name
			} else if name != "" {
				// A namespace can hide ancestors. Still check the visible root.
				available = min(available, fallbackBytes)
			}
			break
		}
	}
	for {
		available = min(available, groupRemaining(root, dir))
		if dir == "." {
			return available
		}
		dir = path.Dir(dir)
	}
}

func groupRemaining(root fs.FS, dir string) uint64 {
	raw, err := fs.ReadFile(root, path.Join(dir, "memory.max"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fallbackBytes
	}
	text := strings.TrimSpace(string(raw))
	if err != nil || text == "max" {
		// The controller may be absent, including at the hierarchy root.
		return math.MaxUint64
	}
	limit, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return fallbackBytes
	}
	raw, readErr := fs.ReadFile(root, path.Join(dir, "memory.current"))
	used, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if readErr != nil || err != nil {
		// With unknown usage, assume at most half the limit is available.
		return min(limit/2, fallbackBytes)
	}
	return remaining(limit, used)
}
