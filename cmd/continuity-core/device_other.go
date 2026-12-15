//go:build !darwin

package main

import (
	"continuity.local/continuity/internal/packet"
	"errors"
)

func inherited() (packet.Device, error) { return nil, errors.New("inherited utun requires macOS") }
