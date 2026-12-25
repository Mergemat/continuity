// Command continuity-core owns an inherited macOS flow
// channel. The parent owns the host's DNS and routes.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/Mergemat/continuity/flowcore"
	"github.com/Mergemat/continuity/internal/buildinfo"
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
	return flowcore.RunManagedFlows(ctx, os.Stdin, os.Stdout, 3)
}
