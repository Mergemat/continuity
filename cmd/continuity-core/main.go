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
	"strconv"
	"strings"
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
	var h packet.Handler = n
	var updates uplinkControl
	verify := n.Check
	if control != nil && os.Getenv("CONTINUITY_MANAGED_REBIND") == "1" {
		if r := relay.EnableRoaming(ctx, n); r != nil {
			h, verify, updates = r, r.Check, r
			defer r.Close()
		}
	}
	if updates == nil {
		defer n.Close()
	}
	if control == nil {
		if cfg.Session || cfg.Extended || cfg.UDPStream || cfg.UDPRetry {
			if err := n.Check(ctx); err != nil {
				dev.Close()
				return err
			}
		}
		return packet.Serve(ctx, dev, n, cfg.Limit)
	}
	return manage(ctx, cancel, control, os.Stdout, verify, updates, func(ready func()) error {
		if flows {
			return flowbridge.ServeReady(ctx, bridge, h, cfg.Limit, ready)
		}
		return packet.ServeReady(ctx, dev, h, cfg.Limit, ready)
	})
}

type uplinkControl interface {
	Prepare(context.Context, string, int, string) error
	Commit() error
	Abort()
}

// The inherited pipe accepts one bounded command at a time. It cannot
// carry new credentials, ports, route rules or alternate gateway IPs.
func changeUplink(ctx context.Context, c uplinkControl, line string) string {
	switch line {
	case "abort":
		c.Abort()
		return "continuity-aborted-v1"
	case "commit":
		if c.Commit() == nil {
			return "continuity-committed-v1"
		}
	default:
		f := strings.Split(line, " ")
		if len(f) == 4 && f[0] == "prepare" && f[1] != "" && f[3] != "" {
			if i, e := strconv.Atoi(f[2]); e == nil && i > 0 && f[2] == strconv.Itoa(i) && c.Prepare(ctx, f[1], i, f[3]) == nil {
				return "continuity-prepared-v1"
			}
		}
	}
	c.Abort()
	return "continuity-rejected-v1"
}

// stdin also carries the parent lifetime. Older supervisors see exactly
// the original handshake unless they explicitly opt into the new one.
func manage(ctx context.Context, cancel context.CancelFunc, control *bufio.Scanner, out io.Writer, verify func(context.Context) error, updates uplinkControl, serve func(func()) error) error {
	version := "continuity-ready-v1"
	if updates != nil {
		version = "continuity-ready-v2"
	}
	commands := make(chan string, 1)
	go func() {
		defer cancel()
		for control.Scan() {
			command := control.Text()
			if len(command) > 96 || command != "check" && (updates == nil || command != "commit" && command != "abort" && !strings.HasPrefix(command, "prepare ")) {
				return
			}
			select {
			case commands <- command:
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
	command := "check"
	for {
		response := version
		if command == "check" {
			if err := verify(ctx); err != nil {
				cancel()
				<-done
				return err
			}
		} else {
			response = changeUplink(ctx, updates, command)
		}
		if _, err := fmt.Fprintln(out, response); err != nil {
			cancel()
			<-done
			return err
		}
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			return <-done
		case command = <-commands:
		}
	}
}
