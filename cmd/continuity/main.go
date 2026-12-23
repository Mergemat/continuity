// Command continuity creates local identities and runs the Flow gateway.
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

	"github.com/Mergemat/continuity/internal/buildinfo"
	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/relay"
	"github.com/Mergemat/continuity/internal/setup"
)

const usage = `continuity setup HOST         Pair a Flow gateway with Celare over SSH
continuity identity NAME IP    Create an identity valid for 90 days
continuity serve CONFIG.json   Start the Flow gateway
continuity check CONFIG.json   Verify the gateway without changing routes`

func main() {
	args := os.Args[1:]
	if buildinfo.PrintVersion("continuity", args) {
		return
	}
	if len(args) == 0 || args[0] == "--help" {
		fmt.Println(usage)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if errors.Is(err, setup.ErrPortTaken) {
			os.Exit(23)
		}
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "setup" {
		return setup.Run(ctx, args[1:])
	}
	if len(args) == 2 && args[0] == "provision" {
		// Give an in-flight gateway update a chance to restore the old service on SSH loss.
		signal.Ignore(syscall.SIGPIPE)
		ctx, stop := signal.NotifyContext(ctx, syscall.SIGHUP)
		defer stop()
		return setup.Provision(ctx, args[1])
	}
	if len(args) == 3 && args[0] == "identity" {
		return identity.Generate(args[1], args[2])
	}
	if len(args) != 2 || (args[0] != "serve" && args[0] != "check") {
		return errors.New(usage)
	}
	f, err := os.Open(args[1])
	if err != nil {
		return err
	}
	defer f.Close()
	if args[0] == "check" {
		var c relay.NativeConfig
		if err := decode(f, &c); err != nil {
			return err
		}
		n, err := relay.NewNative(ctx, c)
		if err != nil {
			return err
		}
		defer n.Close()
		if err := n.Check(ctx); err != nil {
			return err
		}
		fmt.Println("Flow/2 gateway verified")
		return nil
	}
	var cfg relay.ServerConfig
	if err := decode(f, &cfg); err != nil {
		return err
	}
	return relay.Serve(ctx, cfg)
}

func decode(f io.Reader, cfg any) error {
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if err := d.Decode(cfg); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("expected one configuration")
	}
	return nil
}
