//go:build !darwin

package flowbridge

import (
	"context"
	"errors"
	"net"
)

var errUnsupported = errors.New("managed flow sockets require macOS")

func Open(int) (*net.UnixConn, error)                                       { return nil, errUnsupported }
func ServeReady(context.Context, *net.UnixConn, Handler, int, func()) error { return errUnsupported }
