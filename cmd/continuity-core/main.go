// Command continuity-core owns an inherited macOS packet device, never
// the host's DNS or routes. The parent decides when to install routes.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/Mergemat/continuity/internal/buildinfo"
	"github.com/Mergemat/continuity/internal/packet"
	"github.com/Mergemat/continuity/internal/relay"
)

func main() {
	if buildinfo.PrintVersion("continuity-core", os.Args[1:]) {
		return
	}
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
	var control *bufio.Scanner
	var input io.Reader
	if args[0] == "--managed" {
		control = bufio.NewScanner(os.Stdin)
		if !control.Scan() {
			return errors.New("missing managed configuration")
		}
		input = bytes.NewReader(control.Bytes())
	} else {
		f, err := os.Open(args[0])
		if err != nil {
			return err
		}
		defer f.Close()
		input = f
	}
	dec := json.NewDecoder(input)
	dec.DisallowUnknownFields()
	var cfg relay.NativeConfig
	err := dec.Decode(&cfg)
	if err == nil && dec.Decode(new(any)) != io.EOF {
		err = errors.New("expected a single configuration")
	}
	if err != nil {
		return err
	}
	if cfg.Limit == 0 {
		cfg.Limit = 12
	}
	if cfg.Limit < 1 || cfg.Limit > 64 {
		return errors.New("invalid flow limit")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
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
	if control == nil {
		if cfg.Extended || cfg.UDPStream || cfg.UDPRetry {
			if err := n.Check(ctx); err != nil {
				dev.Close()
				return err
			}
		}
		return packet.Serve(ctx, dev, n, cfg.Limit)
	}
	return manage(ctx, cancel, control, dev, n, cfg.Limit)
}

// stdin is also the parent lifetime signal. The only post-start command
// rechecks the existing gateway bindings after routes change.
func manage(ctx context.Context, cancel context.CancelFunc, control *bufio.Scanner, dev packet.Device, n *relay.Native, limit int) error {
	check := make(chan struct{}, 1)
	go func() {
		defer cancel()
		for control.Scan() {
			if control.Text() != "check" {
				return
			}
			select {
			case check <- struct{}{}:
			case <-ctx.Done():
				return
			}
		}
	}()
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- packet.ServeReady(ctx, dev, n, limit, func() { close(started) }); cancel() }()
	select {
	case err := <-done:
		return err
	case <-started:
	}
	for {
		if err := n.Check(ctx); err != nil {
			cancel()
			<-done
			return err
		}
		if _, err := fmt.Fprintln(os.Stdout, "continuity-ready-v1"); err != nil {
			cancel()
			<-done
			return err
		}
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			return <-done
		case <-check:
		}
	}
}
