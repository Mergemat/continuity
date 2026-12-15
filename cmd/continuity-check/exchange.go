package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"os"
	"time"

	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/link"
)

func serveExchange(ctx context.Context, creds *tls.Config, udp, tcp, alternate string) error {
	b, err := link.Listen(udp, tcp, alternate)
	if err != nil {
		return err
	}
	defer b.Close()
	return serveListeners(ctx, creds, b)
}

func serveListeners(ctx context.Context, creds *tls.Config, b link.Bindings) error {
	r, w := io.Pipe()
	session := exchange.NewSession(ctx, pipeEnd{r, w})
	defer session.Close()
	return b.Serve(ctx, creds, session, session.Wait)
}

func checkExchange(ctx context.Context, creds *tls.Config, udp, tcp string, opts dialOptions, timeout time.Duration, n int, cut bool) error {
	d := new(net.Dialer)
	if opts.device != "" {
		if err := link.BindDevice(d, opts.device); err != nil {
			return err
		}
	}
	pool, err := link.NewPool(ctx, creds, d, udp, tcp, opts.alternate)
	if err != nil {
		return err
	}
	defer pool.Close()
	c := pool.Client(timeout)
	c.BlocksOnly = opts.blocks
	c.TraceDownload = true
	first, family := "", ""
	var standbyAtCut bool
	stats := func() map[string]any {
		result := pool.Stats(c)
		result["version"] = 2
		result["dropped"] = first
		result["cutAddress"] = opts.cutAddress
		if final, ok := result["lastPath"]; ok {
			result["finalTransport"] = final
			delete(result, "lastPath")
		}
		if first != "" {
			result["standbyOpenedAtCut"] = standbyAtCut
			result["droppedFamily"] = family
		}
		return result
	}
	err = exercise(ctx, n, cut || opts.cutAddress, func(ctx context.Context, ep pipeEnd) error { return c.Run(ctx, ep) }, func() {
		idx := c.Active()
		first, family = link.Protocol(idx), pool.Family(idx)
		for i, ok := range c.OpenedPaths() {
			if ok && i != idx && (!opts.cutAddress || i/2 != idx/2) {
				standbyAtCut = true
			}
		}
		if opts.cutAddress {
			c.DropAddress()
		} else {
			c.DropActive()
		}
	}, stats)
	if err != nil {
		failure := stats()
		failure["ok"] = false
		json.NewEncoder(os.Stderr).Encode(failure)
	}
	return err
}
