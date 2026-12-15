package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"continuity.local/continuity/exchange"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func h2Only() *http.Protocols { p := new(http.Protocols); p.SetHTTP2(true); return p }

func serveExchange(ctx context.Context, creds *tls.Config, udp, tcp string) error {
	pc, err := net.ListenPacket("udp", udp)
	if err != nil {
		return err
	}
	defer pc.Close()
	l, err := net.Listen("tcp", tcp)
	if err != nil {
		return err
	}
	defer l.Close()
	return serveListeners(ctx, creds, pc, l)
}
func serveListeners(ctx context.Context, creds *tls.Config, pc net.PacketConn, l net.Listener) error {
	r, w := io.Pipe()
	session := exchange.NewSession(ctx, pipeEnd{r, w})
	defer session.Close()
	h2 := &http.Server{TLSConfig: creds.Clone(), Handler: session, Protocols: h2Only(), ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 16384}
	h3 := &http3.Server{TLSConfig: creds.Clone(), Handler: session, MaxHeaderBytes: 16384}
	defer h2.Close()
	defer h3.Close()
	done := make(chan error, 3)
	go func() { done <- h2.ServeTLS(l, "", "") }()
	go func() { done <- h3.Serve(pc) }()
	go func() { done <- session.Wait() }()
	if err := <-done; err != nil {
		return err
	}
	shutdown, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	closed := make(chan struct{})
	go func() { h2.Shutdown(shutdown); close(closed) }()
	h3.Shutdown(shutdown)
	<-closed
	return nil
}

func checkExchange(ctx context.Context, creds *tls.Config, udp, tcp string, opts dialOptions, timeout time.Duration, n int, cut bool) error {
	var configs [2]*tls.Config
	for i, addr := range []string{udp, tcp} {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return err
		}
		ip, err := literalIP(host)
		if err != nil {
			return err
		}
		configs[i] = creds.Clone()
		configs[i].ServerName = ip.String()
	}
	d := new(net.Dialer)
	if opts.device != "" {
		if err := bindDevice(d, opts.device); err != nil {
			return err
		}
	}
	h2 := &http.Transport{TLSClientConfig: configs[1], Protocols: h2Only(), DialContext: d.DialContext, DisableCompression: true}
	defer h2.CloseIdleConnections()
	h3 := &http3.Transport{TLSClientConfig: configs[0], DisableCompression: true}
	if opts.device != "" {
		remote, err := net.ResolveUDPAddr("udp", udp)
		if err != nil {
			return err
		}
		network, addr := "udp6", "[::]:0"
		if remote.IP.To4() != nil {
			network, addr = "udp4", "0.0.0.0:0"
		}
		lc := net.ListenConfig{Control: d.Control}
		pc, err := lc.ListenPacket(ctx, network, addr)
		if err != nil {
			return err
		}
		defer pc.Close()
		tr := &quic.Transport{Conn: pc}
		defer tr.Close()
		h3.Dial = func(ctx context.Context, authority string, t *tls.Config, q *quic.Config) (*quic.Conn, error) {
			if authority != udp {
				return nil, errors.New("unexpected QUIC target")
			}
			return tr.Dial(ctx, remote, t, q)
		}
	}
	defer h3.Close()
	c := exchange.NewClient([2]exchange.Path{{Address: udp, Transport: h3}, {Address: tcp, Transport: h2}}, timeout)
	c.BlocksOnly = opts.blocks
	labels := [2]string{"h3", "h2"}
	first := ""
	var standbyAtCut bool
	stats := func() map[string]any {
		count, retries := c.Counts()
		opened := c.Opened()
		result := map[string]any{
			"version": 2, "dropped": first, "finalTransport": labels[c.Active()],
			"h3Opened": opened[0], "h2Opened": opened[1],
			"samePathRetries": c.SamePathRetries(), "streaming": c.Streaming(),
			"requests": count, "retries": retries,
		}
		if first != "" {
			result["standbyOpenedAtCut"] = standbyAtCut
		}
		return result
	}
	err := exercise(ctx, n, cut, func(ctx context.Context, ep pipeEnd) error { return c.Run(ctx, ep) }, func() {
		standbyAtCut = c.Opened()[c.Active()^1]
		first = labels[c.Active()]
		c.DropActive()
		if first == "h3" {
			h3.Close()
		} else {
			h2.CloseIdleConnections()
		}
	}, stats)
	if err != nil {
		failure := stats()
		failure["ok"] = false
		if !c.Opened()[0] && !c.Opened()[1] {
			delete(failure, "finalTransport")
		}
		json.NewEncoder(os.Stderr).Encode(failure)
	}
	return err
}
