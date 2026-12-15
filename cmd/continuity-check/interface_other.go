//go:build !darwin

package main

import (
	"errors"
	"net"
)

func bindDevice(*net.Dialer, string) error {
	return errors.New("-interface is only available on macOS")
}
