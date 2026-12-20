package capacity

import (
	"encoding/binary"
	"syscall"
)

func availableMemory() uint64 {
	// syscall.Sysctl strips one final NUL even for a binary value.
	raw, err := syscall.Sysctl("hw.memsize")
	if err != nil || len(raw) < 7 || len(raw) > 8 {
		return fallbackBytes
	}
	var buf [8]byte
	copy(buf[:], raw)
	if n := binary.NativeEndian.Uint64(buf[:]); n > 0 {
		return n
	}
	return fallbackBytes
}
