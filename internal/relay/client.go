package relay

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Mergemat/continuity/internal/capacity"
	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
)

type ClientConfig struct {
	QueueStart        bool   `json:"queue_start,omitempty"`
	SlowDownloadKbps  int    `json:"slow_download_kbps,omitempty"`
	Interface         string `json:"interface,omitempty"`
	LocalIdentity     string `json:"local_identity,omitempty"`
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
	if config.SlowDownloadKbps < 0 || config.SlowDownloadKbps > 1000000 {
		return errors.New("invalid slow download threshold")
	}
	if config.QueueStart && (config.BlocksOnly || config.SOCKS && config.LocalIdentity == "") {
		return errors.New("queue_start needs cursor mode and a pinned SOCKS listener or fixed service")
	}
	if config.UDP && !config.SOCKS {
		return errors.New("udp requires socks")
	}
	if config.Limit == 0 {
		config.Limit = 12
	}
	if config.Limit < 1 || config.Limit > capacity.Max {
		return errors.New("invalid connection limit")
	}
	cfg, _, err := identity.Load(config.Identity, []string{config.ServerCertificate}, false)
	if err != nil {
		return err
	}
	var localTLS *tls.Config
	if config.LocalIdentity != "" {
		localTLS, err = localServer(config, l.Addr().(*net.TCPAddr).AddrPort(), cfg)
		if err != nil {
			return err
		}
	}
	d := new(net.Dialer)
	if config.Interface != "" {
		if err = link.BindDevice(d, config.Interface); err != nil {
			return err
		}
	}
	pool, err := link.NewPool(ctx, cfg, d, config.Remote, config.Remote, config.AlternateRemote)
	if err != nil {
		return err
	}
	defer pool.Close()
	return acceptClients(ctx, l, pool, config, cfg, localTLS)
}

type localConn interface {
	net.Conn
	CloseWrite() error
}
type idleTCP struct{ localConn }

func (c idleTCP) Read(b []byte) (int, error) {
	c.SetReadDeadline(time.Now().Add(4 * time.Minute))
	return c.localConn.Read(b)
}
func (c idleTCP) Write(b []byte) (int, error) {
	c.SetDeadline(time.Now().Add(4 * time.Minute))
	return c.localConn.Write(b)
}

func acceptClients(parent context.Context, l *net.TCPListener, pool *link.Pool, config ClientConfig, cfg, localTLS *tls.Config) error {
	ctx, cancel := context.WithCancel(parent)
	var clients sync.WaitGroup
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer func() { cancel(); stop(); clients.Wait() }()
	slots := make(chan struct{}, config.Limit)
	for {
		raw, err := l.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			raw.Close()
			continue
		}
		clients.Go(func() {
			defer func() { <-slots }()
			closeOnStop := context.AfterFunc(ctx, func() { raw.Close() })
			defer closeOnStop()
			defer raw.Close()
			queued := config.QueueStart && !config.SOCKS
			var local localConn = raw
			if localTLS != nil {
				raw.SetDeadline(time.Now().Add(5 * time.Second))
				secured := tls.Server(raw, localTLS)
				if secured.HandshakeContext(ctx) != nil {
					return
				}
				defer secured.Close()
				local = secured
				queued = config.QueueStart && secured.ConnectionState().NegotiatedProtocol == queueALPN
			}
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
				queued = queued && strings.HasSuffix(target, ":443")
				reply = func(err error) error {
					if err != nil {
						return socksReply(local, 5)
					}
					return socksReply(local, 0)
				}
			}
			client := pool.Client(12 * time.Second)
			client.TraceDownload = config.Stats
			client.SlowDownloadKbps = config.SlowDownloadKbps
			client.BlocksOnly = config.BlocksOnly
			client.Stall = 4 * time.Second
			client.HedgeFrames = true
			begin := time.Now()
			var initial []byte
			var err error
			if _, ok := client.StartPath(); queued && ok {
				if reply != nil {
					if reply(nil) != nil {
						return
					}
					reply = nil
				}
				initial, err = prefix(local)
				if err != nil {
					return
				}
			}
			if len(initial) > 0 {
				err = client.ConnectPrefix(ctx, idleTCP{local}, target, initial)
			} else {
				err = client.Connect(ctx, idleTCP{local}, target, reply)
			}
			if config.Stats {
				stats := pool.Stats(client)
				stats["durationMs"] = time.Since(begin).Milliseconds()
				stats["ok"] = err == nil
				json.NewEncoder(os.Stderr).Encode(stats)
			}
		})
	}
}
