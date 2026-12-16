package capacity

import "os"

func availableMemory() uint64 {
	info, _ := os.ReadFile("/proc/meminfo")
	available := memAvailable(string(info))
	// Constrain all lookups derived from cgroup membership to this mount.
	root, err := os.OpenRoot("/sys/fs/cgroup")
	if err != nil {
		return available
	}
	defer root.Close()
	groups, _ := os.ReadFile("/proc/self/cgroup")
	return cgroupAvailable(root.FS(), string(groups), available)
}
