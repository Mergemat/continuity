//go:build darwin || linux

package capacity

import "golang.org/x/sys/unix"

func fileLimit() uint64 {
	var r unix.Rlimit
	if unix.Getrlimit(unix.RLIMIT_NOFILE, &r) != nil {
		return fallbackFiles
	}
	return r.Cur
}
