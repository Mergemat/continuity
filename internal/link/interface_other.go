//go:build !darwin

package link

import (
	"errors"
	"net"
)

func BindDevice(*net.Dialer, string) error {
	return errors.New("interface binding is only available on macOS")
}
