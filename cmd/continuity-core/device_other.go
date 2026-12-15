//go:build !darwin

package main

import (
	"errors"
	"github.com/Mergemat/continuity/internal/packet"
)

func inherited() (packet.Device, error) { return nil, errors.New("inherited utun requires macOS") }
