package link

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Mergemat/continuity/exchange"
	"github.com/quic-go/quic-go"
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
		// Default per-connection logs can include a peer address or untrusted
		// handshake data. Serve errors still reach the caller through done.
		h2 := &http.Server{ErrorLog: log.New(io.Discard, "", 0), TLSConfig: cfg.Clone(), Handler: handler, Protocols: http2Only(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 45 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 8192}
		h3 := &http3.Server{ReadHeaderTimeout: 5 * time.Second, Logger: slog.New(slog.DiscardHandler), EnableDatagrams: datagrams, TLSConfig: cfg.Clone(), Handler: handler, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 8192}
		h3.ConnContext = replayContext
		if sized, ok := handler.(interface{ IncomingStreams() int }); ok {
			h3.QUICConfig = &quic.Config{MaxIncomingStreams: int64(sized.IncomingStreams())}
		}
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

func replayContext(ctx context.Context, c *quic.Conn) context.Context {
	return exchange.WithReplayPath(ctx, func() (uint64, time.Duration, time.Duration) {
		s := c.ConnectionStats()
		return s.CongestionWindow, s.MinRTT, s.SmoothedRTT
	})
}
