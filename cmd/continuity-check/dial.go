package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/Mergemat/continuity/internal/link"
)

type dialOptions struct {
	alternate  string
	cutAddress bool
	blocks     bool
	device     string
	fallback   netip.Addr
}

// A retry only covers TCP establishment. Authentication errors must
// terminate the trial. Never race two connections into a single listener.
func (opt dialOptions) connect(ctx context.Context, addr string) (net.Conn, string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, "", err
	}
	ip, err := literalIP(host)
	if err != nil {
		return nil, "", err
	}
	d := new(net.Dialer)
	if opt.device != "" {
		if err := link.BindDevice(d, opt.device); err != nil {
			return nil, "", err
		}
	}
	retry := opt.fallback.IsValid() && ip.Is4() != opt.fallback.Is4()
	if retry {
		d.Timeout = 1500 * time.Millisecond
	}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil && retry && ctx.Err() == nil {
		first := err
		ip = opt.fallback
		d.Timeout = 0
		raw, err = d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if err != nil {
			return nil, "", errors.Join(first, err)
		}
	}
	return raw, ip.String(), err
}
