//go:build !darwin

package link

import (
	"errors"
	"net"
)

func BindDevice(d *net.Dialer, name string) error {
	return BindDeviceIndex(d, name, 0)
}
func BindDeviceIndex(*net.Dialer, string, int) error {
	return errors.New("interface binding is only available on macOS")
}
