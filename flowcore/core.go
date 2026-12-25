// Package flowcore runs the managed Continuity Flow client transport over an
// inherited Unix datagram control socket (flowbridge) and stdin/stdout control pipe.
package flowcore

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/Mergemat/continuity/internal/capacity"
	"github.com/Mergemat/continuity/internal/flowbridge"
	"github.com/Mergemat/continuity/internal/relay"
)

// RunManagedFlows reads one JSON NativeConfig line from stdin, serves routed
// flows received on flowFD until stdin closes or ctx is cancelled, and writes
// readiness and uplink-rebind responses to stdout.
func RunManagedFlows(ctx context.Context, stdin io.Reader, stdout io.Writer, flowFD int) error {
	control := bufio.NewScanner(stdin)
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
	bridge, err := flowbridge.Open(flowFD)
	if err != nil {
		return err
	}
	n, err := relay.NewNative(ctx, cfg)
	if err != nil {
		bridge.Close()
		return err
	}
	session := relay.Manage(ctx, n)
	defer session.Close()
	return manage(ctx, cancel, control, stdout, session.Check, session, func(ready func()) error {
		return flowbridge.ServeReady(ctx, bridge, session, cfg.Limit, ready)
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

func manage(ctx context.Context, cancel context.CancelFunc, control *bufio.Scanner, out io.Writer, verify func(context.Context) error, updates uplinkControl, serve func(func()) error) error {
	version := "continuity-ready-v2"
	commands := make(chan string, 1)
	go func() {
		defer cancel()
		for control.Scan() {
			command := control.Text()
			if len(command) > 96 || command != "check" && command != "commit" && command != "abort" && !strings.HasPrefix(command, "prepare ") {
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
		if command != "check" {
			response = changeUplink(ctx, updates, command)
		} else if err := verify(ctx); err != nil {
			cancel()
			<-done
			return err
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
