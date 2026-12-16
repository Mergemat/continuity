package capacity

import "golang.org/x/sys/unix"

func availableMemory() uint64 {
	n, err := unix.SysctlUint64("hw.memsize")
	if err != nil || n == 0 {
		return fallbackBytes
	}
	return n
}
