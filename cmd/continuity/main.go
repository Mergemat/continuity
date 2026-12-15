// Command continuity runs a mutually authenticated Exchange gateway or local client.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/Mergemat/continuity/internal/buildinfo"
	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/relay"
)

func main() {
	if buildinfo.PrintVersion("continuity", os.Args[1:]) {
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func load(file string, dst any) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("expected one configuration")
	}
	return nil
}
func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: continuity keygen -id PREFIX [-ips IP,IP] [-days N] | serve SERVER.json | connect CLIENT.json | local-link CLIENT.json")
	}
	if args[0] == "keygen" {
		flags := flag.NewFlagSet("keygen", flag.ContinueOnError)
		id := flags.String("id", "", "identity file prefix")
		ips := flags.String("ips", "127.0.0.1,::1", "server IPs for certificate verification")
		days := flags.Int("days", identity.DefaultDays, "certificate lifetime in days (1-365)")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if *id == "" || flags.NArg() != 0 {
			return errors.New("expected -id PREFIX")
		}
		return identity.GenerateForDays(*id, *ips, *days)
	}
	if len(args) != 2 {
		return errors.New("provide one JSON config file")
	}
	switch args[0] {
	case "serve":
		var cfg relay.ServerConfig
		if err := load(args[1], &cfg); err != nil {
			return err
		}
		return relay.Serve(ctx, cfg)
	case "connect", "local-link":
		var cfg relay.ClientConfig
		if err := load(args[1], &cfg); err != nil {
			return err
		}
		if args[0] == "local-link" {
			uri, err := relay.LocalLink(cfg)
			if err != nil {
				return err
			}
			fmt.Println(uri)
			return nil
		}
		return relay.Connect(ctx, cfg)
	default:
		return errors.New("unknown command")
	}
}
