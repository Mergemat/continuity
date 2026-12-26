package setup

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

type celare struct{ binary, dir string }

// Keep profile parsing and edits in Celare. Never forward CLI output to the
// app, even for a failed command.
func (c celare) run(ctx context.Context, dst any, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.binary, append([]string{"--json"}, args...)...)
	cmd.Env = append(cmd.Environ(), "CELARE_CONFIG_DIR="+c.dir)
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	var result struct {
		OK    bool
		Next  []string
		Data  json.RawMessage
		Error struct{ Code string }
	}
	if json.Unmarshal(out, &result) != nil {
		return configInvalid
	}
	if args[0] == "status" && slices.Contains(result.Next, "celare service install") {
		return failure{"service_outdated", "update the Celare background service first"}
	}
	if result.Error.Code == "routing_required" {
		return failure{"routing_required", "check global and proxy DNS in Celare or choose Full tunnel"}
	}
	if err != nil || !result.OK || string(result.Data) == "null" || len(result.Data) == 0 || dst != nil && json.Unmarshal(result.Data, dst) != nil {
		return configInvalid
	}
	return nil
}

func (o options) altEndpoint() string {
	if o.alternate == "" {
		return ""
	}
	return net.JoinHostPort(o.alternate, strconv.Itoa(o.port))
}

func (c celare) profile(ctx context.Context, o options) (string, error) {
	if _, err := os.Lstat(filepath.Join(c.dir, "config.toml")); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	args := []string{"config", "check"}
	if !o.fullTunnel {
		args = append(args, "--flow")
	}
	if !o.fullTunnel && o.dns != "" {
		args = append(args, "--flow-dns", o.dns)
	}
	if err := c.run(ctx, nil, args...); err != nil {
		return "", err
	}
	saved, err := c.loadProfile(ctx, o.name)
	if err != nil || saved.Name == "" {
		return "", err
	}
	if saved.FullTunnel != o.fullTunnel {
		return "", failure{"routing_mismatch", "use the saved profile's routing mode"}
	}
	p := saved.Node
	if !p.Packet.Flow || p.Username != o.device || p.Port != o.port ||
		o.address != "" && p.Address != o.address || p.Packet.Extended != o.allPorts ||
		p.Packet.Alternate != o.altEndpoint() || p.Packet.CoverSNI != o.coverHost() ||
		p.Packet.Prefer != o.prefer || p.Packet.DNS != o.dns ||
		p.Packet.CoverPort != 0 && p.Packet.CoverPort != o.coverPort() {
		return "", profileTaken
	}
	return p.Address, nil
}

func (c celare) add(ctx context.Context, o options, ip string) error {
	if _, err := os.Lstat(filepath.Join(c.dir, "config.toml")); errors.Is(err, os.ErrNotExist) {
		if err := c.run(ctx, nil, "config", "init"); err != nil {
			return err
		}
	}
	args := []string{"nodes", "add", "--name", o.name}
	if o.fullTunnel {
		args = append(args, "--full-tunnel")
	}
	return c.run(ctx, nil, append(args, o.link(ip))...)
}

func (c celare) test(ctx context.Context, name string) error {
	var data struct {
		Results []struct {
			Node, Reason string
			OK           bool
		}
	}
	if err := c.run(ctx, &data, "nodes", "test", "--timeout", "15s", "--", name); err != nil || len(data.Results) != 1 || data.Results[0].Node != name {
		return probeFailed
	}
	r := data.Results[0]
	if r.OK && r.Reason == "" {
		return nil
	}
	switch r.Reason {
	case "no_ipv4_route", "no_ipv6_route", "no_default_route":
		return failure{r.Reason, "profile saved. Reconnect to a network with a route to your VPS"}
	}
	return probeFailed
}

func (o options) coverPort() int {
	_, port, _ := strings.Cut(o.coverDest(), ":")
	p, _ := strconv.Atoi(port)
	return p
}

func (o options) link(ip string) string {
	q := url.Values{"flow": {"1"}, "udp": {"1"}}
	if o.allPorts {
		q.Set("ports", "1")
	}
	if o.alternate != "" {
		q.Set("alt", o.altEndpoint())
	}
	if o.coverHost() != "" {
		q.Set("cover", o.coverHost())
		if !o.unknownCoverPort {
			q.Set("cover_port", strconv.Itoa(o.coverPort()))
		}
	}
	if o.dns != "" {
		q.Set("dns", o.dns)
	}
	if o.prefer != "" {
		q.Set("prefer", o.prefer)
	}
	if o.servicePort != 0 && o.servicePort != o.port {
		q.Set("service_port", strconv.Itoa(o.servicePort))
	}
	link := url.URL{Scheme: "continuity", User: url.User(o.device), Host: net.JoinHostPort(ip, strconv.Itoa(o.port)), RawQuery: q.Encode(), Fragment: o.name}

	return link.String()
}
