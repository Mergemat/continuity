package relay

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"time"

	"continuity.local/continuity/exchange"
	"continuity.local/continuity/internal/identity"
	"github.com/quic-go/quic-go/http3"
)

type ClientConfig struct {
	BlocksOnly        bool   `json:"blocks_only,omitempty"`
	Identity          string `json:"identity"`
	ServerCertificate string `json:"server_certificate"`
	Remote            string `json:"remote"`
	Listen            string `json:"listen"`
	SOCKS             bool   `json:"socks"`
	Limit             int    `json:"limit,omitempty"`
	Stats             bool   `json:"stats,omitempty"`
}

func Connect(ctx context.Context, config ClientConfig) error {
	addr, err := netip.ParseAddrPort(config.Listen)
	if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 {
		return errors.New("client listener must be a loopback IP and port")
	}
	l, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		return err
	}
	defer l.Close()
	return connect(ctx, config, l)
}

func connect(ctx context.Context, config ClientConfig, l *net.TCPListener) error {
	remote, err := netip.ParseAddrPort(config.Remote)
	if err != nil || remote.Port() == 0 {
		return errors.New("invalid server address")
	}
	ip, err := identity.LiteralIP(remote.Addr().String())
	if err != nil {
		return err
	}
	if config.Limit == 0 {
		config.Limit = 12
	}
	if config.Limit < 1 || config.Limit > 64 {
		return errors.New("invalid connection limit")
	}
	cfg, _, err := identity.Load(config.Identity, []string{config.ServerCertificate}, false)
	if err != nil {
		return err
	}
	cfg.ServerName = ip.String()
	// Keep separate pools for each identity. Connections multiplex application
	// sessions, including the standby, so opening a tab needs no new keypair.
	h2 := &http.Transport{TLSClientConfig: cfg.Clone(), Protocols: http2Only(), DisableCompression: true, IdleConnTimeout: 90 * time.Second}
	h3 := &http3.Transport{TLSClientConfig: cfg.Clone(), DisableCompression: true}
	defer h2.CloseIdleConnections()
	defer h3.Close()
	paths := [2]exchange.Path{{Address: config.Remote, Transport: h3}, {Address: config.Remote, Transport: h2}}
	return acceptClients(ctx, l, paths, config)
}

type idleTCP struct{ *net.TCPConn }

func (c idleTCP) Read(b []byte) (int, error) {
	c.SetReadDeadline(time.Now().Add(4 * time.Minute))
	return c.TCPConn.Read(b)
}
func (c idleTCP) Write(b []byte) (int, error) {
	c.SetDeadline(time.Now().Add(4 * time.Minute))
	return c.TCPConn.Write(b)
}

func acceptClients(parent context.Context, l *net.TCPListener, paths [2]exchange.Path, config ClientConfig) error {
	ctx, cancel := context.WithCancel(parent)
	var clients sync.WaitGroup
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer func() { cancel(); stop(); clients.Wait() }()
	slots := make(chan struct{}, config.Limit)
	for {
		local, err := l.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			local.Close()
			continue
		}
		clients.Go(func() {
			defer func() { <-slots }()
			closeOnStop := context.AfterFunc(ctx, func() { local.Close() })
			defer closeOnStop()
			defer local.Close()
			var target string
			var reply func(error) error
			if config.SOCKS {
				name, err := socksRequest(local)
				if err != nil {
					return
				}
				target = name
				reply = func(err error) error {
					if err != nil {
						return socksReply(local, 5)
					}
					return socksReply(local, 0)
				}
			}
			client := exchange.NewClient(paths, 12*time.Second)
			client.BlocksOnly = config.BlocksOnly
			client.Stall = 4 * time.Second
			begin := time.Now()
			err := client.Connect(ctx, idleTCP{local}, target, reply)
			if config.Stats {
				count, retries := client.Counts()
				// Never emit destinations, addresses, session IDs, raw errors or keys.
				opened := client.Opened()
				last := ""
				if opened[0] || opened[1] {
					last = [2]string{"h3", "h2"}[client.Active()]
				}
				json.NewEncoder(os.Stderr).Encode(map[string]any{
					"ok": err == nil, "durationMs": time.Since(begin).Milliseconds(),
					"h3Opened": opened[0], "h2Opened": opened[1], "lastPath": last,
					"samePathRetries": client.SamePathRetries(), "streaming": client.Streaming(),
					"requests": count, "retries": retries, "stalls": client.Stalls(),
				})
			}
		})
	}
}
