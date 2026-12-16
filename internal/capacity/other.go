//go:build !linux && !darwin

package capacity

func availableMemory() uint64 { return fallbackBytes }
func fileLimit() uint64       { return fallbackFiles }
