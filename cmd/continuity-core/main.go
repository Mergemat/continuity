// Command continuity-core owns an inherited macOS packet device or flow
// channel. The parent owns the host's DNS and routes.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/Mergemat/continuity/internal/buildinfo"
	"github.com/Mergemat/continuity/internal/capacity"
	"github.com/Mergemat/continuity/internal/flowbridge"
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

// Celare-managed sessions size themselves from the Mac. A manually
// configured limit still takes precedence over automatic sizing.
func flowLimit(configured int, managed bool) (int, error) {
	if configured == 0 {
		if managed {
			return capacity.Current(), nil
		}
		return 12, nil
	}
	if configured < 1 || configured > capacity.Max {
		return 0, errors.New("invalid flow limit")
	}
	return configured, nil
}

func run(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: continuity-core CONFIG.json | --managed | --managed-flows (inherited fd 3)")
	}
	var control *bufio.Scanner
	var input io.Reader
	flows := args[0] == "--managed-flows"
	if args[0] == "--managed" || flows {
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
	cfg.Managed = control != nil
	cfg.Limit, err = flowLimit(cfg.Limit, cfg.Managed)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var dev packet.Device
	var bridge *net.UnixConn
	if flows {
		bridge, err = flowbridge.Open(3)
		dev = bridge
	} else {
		dev, err = inherited()
	}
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
	return manage(ctx, cancel, control, os.Stdout, n.Check, func(ready func()) error {
		if flows {
			return flowbridge.ServeReady(ctx, bridge, n, cfg.Limit, ready)
		}
		return packet.ServeReady(ctx, dev, n, cfg.Limit, ready)
	})
}

// stdin is also the parent lifetime signal. The only post-start command
// rechecks the existing gateway bindings after routes change.
func manage(ctx context.Context, cancel context.CancelFunc, control *bufio.Scanner, out io.Writer, verify func(context.Context) error, serve func(func()) error) error {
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
	go func() {
		done <- serve(func() { close(started) })
		cancel()
	}()
	select {
	case err := <-done:
		return err
	case <-started:
	}
	for {
		if err := verify(ctx); err != nil {
			cancel()
			<-done
			return err
		}
		if _, err := fmt.Fprintln(out, "continuity-ready-v1"); err != nil {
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
