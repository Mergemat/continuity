package relay

import (
	"context"
	"continuity.local/continuity/internal/identity"
	"errors"
	"github.com/quic-go/quic-go/http3"
	"net"
	"net/http"
	"net/netip"
	"time"
)

type ServerConfig struct {
	Identity string   `json:"identity"`
	Listen   string   `json:"listen"`
	Devices  []Device `json:"devices"`
}

func http2Only() *http.Protocols { p := new(http.Protocols); p.SetHTTP2(true); return p }

func Serve(ctx context.Context, config ServerConfig) error {
	a, err := netip.ParseAddrPort(config.Listen)
	if err != nil || a.Port() == 0 || a.Addr().IsMulticast() {
		return errors.New("server listener requires an explicit address and port")
	}
	l, err := net.Listen("tcp", config.Listen)
	if err != nil {
		return err
	}
	defer l.Close()
	pc, err := net.ListenPacket("udp", l.Addr().String())
	if err != nil {
		return err
	}
	defer pc.Close()
	return serve(ctx, config, l, pc)
}
func serve(ctx context.Context, config ServerConfig, l net.Listener, pc net.PacketConn) error {
	files := make([]string, len(config.Devices))
	for i, d := range config.Devices {
		files[i] = d.Certificate
	}
	cfg, pins, err := identity.Load(config.Identity, files, true)
	if err != nil {
		return err
	}
	policies := make(map[identity.Pin]Policy)
	for i, pin := range pins {
		policies[pin], err = config.Devices[i].policy()
		if err != nil {
			return err
		}
	}
	gateway := NewGateway(ctx, policies)
	defer gateway.Close()
	s2 := &http.Server{Handler: gateway, TLSConfig: cfg.Clone(), Protocols: http2Only(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 45 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 8192}
	s3 := &http3.Server{Handler: gateway, TLSConfig: cfg.Clone(), IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 8192}
	done := make(chan error, 2)
	go func() { done <- s2.ServeTLS(l, "", "") }()
	go func() { done <- s3.Serve(pc) }()
	select {
	case err = <-done:
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
	case <-ctx.Done():
		err = nil
	}
	s2.Close()
	s3.Close()
	return err
}
