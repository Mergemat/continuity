package link

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"
)

type Binding struct {
	TCP net.Listener
	UDP net.PacketConn
}
type Bindings []Binding

func (b Bindings) Close() {
	for _, s := range b {
		s.TCP.Close()
		s.UDP.Close()
	}
}

// Bind both addresses before accepting any traffic. Either all listeners
// belong to one gateway and session table, or startup fails.
func Listen(udp, tcp, alternate string) (Bindings, error) {
	pairs, err := addresses(udp, tcp, alternate, true)
	if err != nil {
		return nil, err
	}
	var out Bindings
	for _, a := range pairs {
		l, err := net.Listen("tcp", a[1].String())
		if err != nil {
			out.Close()
			return nil, err
		}
		pc, err := net.ListenPacket("udp", a[0].String())
		if err != nil {
			l.Close()
			out.Close()
			return nil, err
		}
		out = append(out, Binding{TCP: l, UDP: pc})
	}
	return out, nil
}

func (b Bindings) Serve(ctx context.Context, cfg *tls.Config, handler http.Handler, wait func() error) error {
	type service interface {
		Shutdown(context.Context) error
		Close() error
	}
	capability, ok := handler.(interface{ SupportsDatagrams() bool })
	datagrams := ok && capability.SupportsDatagrams()
	var servers []service
	done := make(chan error, 2*len(b)+1)
	for _, s := range b {
		h2 := &http.Server{TLSConfig: cfg.Clone(), Handler: handler, Protocols: http2Only(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 45 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 8192}
		h3 := &http3.Server{EnableDatagrams: datagrams, TLSConfig: cfg.Clone(), Handler: handler, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 8192}
		servers = append(servers, h2, h3)
		go func() { done <- h2.ServeTLS(s.TCP, "", "") }()
		go func() { done <- h3.Serve(s.UDP) }()
	}
	if wait != nil {
		go func() { done <- wait() }()
	}
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
	}
	// Allow the final DELETE response to leave the single-use checker.
	if err == nil && wait != nil && ctx.Err() == nil {
		shutdown, cancel := context.WithTimeout(context.Background(), time.Second)
		var workers sync.WaitGroup
		for _, srv := range servers {
			workers.Go(func() { srv.Shutdown(shutdown) })
		}
		workers.Wait()
		cancel()
	}
	for _, srv := range servers {
		srv.Close()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
