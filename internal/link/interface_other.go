//go:build !darwin

package link

import (
	"errors"
	"net"
)

func BindDeviceIndex(*net.Dialer, string, int) error {
	return errors.New("interface binding is only available on macOS")
}
