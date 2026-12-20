// Command continuity-core owns an inherited macOS flow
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
	"os"
	"os/signal"
	"syscall"

	"github.com/Mergemat/continuity/internal/buildinfo"
	"github.com/Mergemat/continuity/internal/capacity"
	"github.com/Mergemat/continuity/internal/flowbridge"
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
	if len(args) != 1 || args[0] != "--managed-flows" {
		return errors.New("usage: continuity-core --managed-flows (inherited fd 3)")
	}
	control := bufio.NewScanner(os.Stdin)
	if !control.Scan() {
		return errors.New("missing managed configuration")
	}
	input := bytes.NewReader(control.Bytes())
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
	if cfg.Interface == "" {
		return errors.New("packet core requires a physical interface")
	}
	if cfg.Limit == 0 {
		cfg.Limit = capacity.Current()
	}
	if cfg.Limit < 1 || cfg.Limit > capacity.Max {
		return errors.New("invalid flow limit")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	bridge, err := flowbridge.Open(3)
	if err != nil {
		return err
	}
	n, err := relay.NewNative(ctx, cfg)
	if err != nil {
		bridge.Close()
		return err
	}
	defer n.Close()
	return manage(ctx, cancel, control, os.Stdout, n.Check, func(ready func()) error {
		return flowbridge.ServeReady(ctx, bridge, n, cfg.Limit, ready)
	})
}

func manage(ctx context.Context, cancel context.CancelFunc, control *bufio.Scanner, out io.Writer, verify func(context.Context) error, serve func(func()) error) error {
	version := "continuity-ready-v1"
	commands := make(chan struct{}, 1)
	go func() {
		defer cancel()
		for control.Scan() {
			if control.Text() != "check" {
				return
			}
			select {
			case commands <- struct{}{}:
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
		if _, err := fmt.Fprintln(out, version); err != nil {
			cancel()
			<-done
			return err
		}
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			return <-done
		case <-commands:
		}
	}
}
