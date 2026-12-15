package relay

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"continuity.local/continuity/internal/identity"
	"continuity.local/continuity/internal/link"
)

type ClientConfig struct {
	AlternateRemote   string `json:"alternate_remote,omitempty"`
	BlocksOnly        bool   `json:"blocks_only,omitempty"`
	Identity          string `json:"identity"`
	ServerCertificate string `json:"server_certificate"`
	Remote            string `json:"remote"`
	Listen            string `json:"listen"`
	UDP               bool   `json:"udp,omitempty"`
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
	if config.UDP && !config.SOCKS {
		return errors.New("udp requires socks")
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
	pool, err := link.NewPool(ctx, cfg, new(net.Dialer), config.Remote, config.Remote, config.AlternateRemote)
	if err != nil {
		return err
	}
	defer pool.Close()
	return acceptClients(ctx, l, pool, config, cfg)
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

func acceptClients(parent context.Context, l *net.TCPListener, pool *link.Pool, config ClientConfig, cfg *tls.Config) error {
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
				name, udp, err := socksRequest(local, config.UDP)
				if err != nil {
					return
				}
				if udp.IsValid() {
					associate(ctx, local, udp, cfg, config)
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
			client := pool.Client(12 * time.Second)
			client.BlocksOnly = config.BlocksOnly
			client.Stall = 4 * time.Second
			begin := time.Now()
			err := client.Connect(ctx, idleTCP{local}, target, reply)
			if config.Stats {
				stats := pool.Stats(client)
				stats["durationMs"] = time.Since(begin).Milliseconds()
				stats["ok"] = err == nil
				json.NewEncoder(os.Stderr).Encode(stats)
			}
		})
	}
}
