//go:build darwin || linux

package capacity

import "syscall"

func fileLimit() uint64 {
	var r syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &r) != nil {
		return fallbackFiles
	}
	return r.Cur
}
