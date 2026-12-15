// Command continuity-core owns an inherited macOS packet device, never
// the host's DNS or routes. The parent decides when to install routes.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"continuity.local/continuity/internal/packet"
	"continuity.local/continuity/internal/relay"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: continuity-core CONFIG.json (inherited utun on fd 3)")
	}
	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var cfg relay.NativeConfig
	err = dec.Decode(&cfg)
	if err == nil && dec.Decode(new(any)) != io.EOF {
		err = errors.New("expected a single configuration")
	}
	f.Close()
	if err != nil {
		return err
	}
	if cfg.Limit == 0 {
		cfg.Limit = 12
	}
	if cfg.Limit < 1 || cfg.Limit > 64 {
		return errors.New("invalid flow limit")
	}
	dev, err := inherited()
	if err != nil {
		return err
	}
	n, err := relay.NewNative(ctx, cfg)
	if err != nil {
		dev.Close()
		return err
	}
	defer n.Close()
	return packet.Serve(ctx, dev, n, cfg.Limit)
}
