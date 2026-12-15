// Package link shares address validation and TLS transports between the
// multi-device gateway and the standalone echo checker.
package link

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/Mergemat/continuity/exchange"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type pair [2]netip.AddrPort // HTTP/3 then HTTP/2

func addresses(udp, tcp, alternate string, listen bool) ([]pair, error) {
	pairs := make([]pair, 1, 2)
	for i, raw := range []string{udp, tcp, alternate} {
		if i == 2 && raw == "" {
			break
		}
		a, err := netip.ParseAddrPort(raw)
		if err != nil || a.Port() == 0 || a.Addr().Zone() != "" {
			return nil, errors.New("expected an explicit IP and port")
		}
		ip := a.Addr().Unmap()
		if ip.IsMulticast() || (ip.IsUnspecified() && (!listen || alternate != "")) {
			return nil, errors.New("invalid transport address")
		}
		a = netip.AddrPortFrom(ip, a.Port())
		if i < 2 {
			pairs[0][i] = a
			continue
		}
		if pairs[0][0].Addr() != pairs[0][1].Addr() || pairs[0][0].Addr().Is4() == ip.Is4() {
			return nil, errors.New("alternate requires one primary IP and one IP of the other family")
		}
		pairs = append(pairs, pair{a, a})
	}
	return pairs, nil
}

func http2Only() *http.Protocols {
	p := new(http.Protocols)
	p.SetHTTP2(true)
	return p
}

// Pool is scoped to one device and one pinned server. Each address gets
// distinct TCP and QUIC pools and a matching TLS IP verification name.
type Pool struct {
	packets packetConnections
	history exchange.PathHistory
	paths   [][2]exchange.Path
	close   []func()
}

func NewPool(ctx context.Context, cfg *tls.Config, d *net.Dialer, udp, tcp, alternate string) (*Pool, error) {
	pairs, err := addresses(udp, tcp, alternate, false)
	if err != nil {
		return nil, err
	}
	pool := new(Pool)
	for _, a := range pairs {
		qcfg, tcfg := cfg.Clone(), cfg.Clone()
		qcfg.ServerName = a[0].Addr().String()
		tcfg.ServerName = a[1].Addr().String()
		h2 := &http.Transport{TLSClientConfig: tcfg, Protocols: http2Only(), DialContext: d.DialContext, DisableCompression: true, IdleConnTimeout: 90 * time.Second}
		h3 := &http3.Transport{TLSClientConfig: qcfg, DisableCompression: true}
		pool.close = append(pool.close, h2.CloseIdleConnections)
		if d.Control != nil {
			network, bind := "udp6", "[::]:0"
			if a[0].Addr().Is4() {
				network, bind = "udp4", "0.0.0.0:0"
			}
			lc := net.ListenConfig{Control: d.Control}
			pc, err := lc.ListenPacket(ctx, network, bind)
			if err != nil {
				pool.Close()
				return nil, err
			}
			tr := &quic.Transport{Conn: pc}
			pool.close = append(pool.close, func() { tr.Close(); pc.Close() })
			h3.Dial = func(ctx context.Context, authority string, t *tls.Config, q *quic.Config) (*quic.Conn, error) {
				if authority != a[0].String() {
					return nil, errors.New("unexpected QUIC target")
				}
				return tr.Dial(ctx, net.UDPAddrFromAddrPort(a[0]), t, q)
			}
		}
		pool.close = append(pool.close, func() { h3.Close() })
		pool.paths = append(pool.paths, [2]exchange.Path{{Address: a[0].String(), Transport: h3}, {Address: a[1].String(), Transport: h2}})
	}
	return pool, nil
}

func (p *Pool) Close() {
	p.packets.close()
	for i := len(p.close) - 1; i >= 0; i-- {
		p.close[i]()
	}
	p.close = nil
}

func (p *Pool) Client(timeout time.Duration) *exchange.Client {
	var c *exchange.Client
	if len(p.paths) == 2 {
		c = exchange.NewDualClient(p.paths[0], p.paths[1], timeout)
	} else {
		c = exchange.NewClient(p.paths[0], timeout)
	}
	c.History = &p.history
	return c
}

func (p *Pool) Family(i int) string {
	a := netip.MustParseAddrPort(p.paths[i/2][i%2].Address)
	if a.Addr().Is4() {
		return "ipv4"
	}
	return "ipv6"
}

func Protocol(i int) string {
	return [2]string{"h3", "h2"}[i%2]
}

// Stats omits addresses, destinations, raw errors, session IDs and keys.
func (p *Pool) Stats(c *exchange.Client) map[string]any {
	count, retries := c.Counts()
	opened := c.Opened()
	m := map[string]any{
		"h3Opened": opened[0], "h2Opened": opened[1], "requests": count,
		"streaming": c.Streaming(), "prefixStart": c.StartedWithPrefix(), "retries": retries, "samePathRetries": c.SamePathRetries(),
		"stalls": c.Stalls(), "frameTimeouts": c.FrameTimeouts(), "replayTimeouts": c.ReplayTimeouts(), "slowSwitches": c.SlowSwitches(),
	}
	if c.TraceDownload && c.Streaming() {
		m["maxUploadQueueMs"] = c.UploadQueueWait()
		m["bulkHeadStarts"] = c.BulkHeadStarts()
		m["bulkHedges"] = c.BulkHedges()
		m["sameTransportWins"] = c.SameTransportWins()
		resume := c.ResumeWaits()
		m["maxH3ResumeMs"] = max(resume[0], resume[2])
		m["maxH2ResumeMs"] = max(resume[1], resume[3])
		m["frameHedges"], m["hedgeWins"], m["hedgeWaitMs"], m["hedgeReadMs"] = c.FrameHedges()
		m["maxFrameReadMs"], m["maxLocalWriteMs"], m["maxCreditQueueMs"], m["heartbeats"] = c.DownloadTimings()
	}
	if opened[0] || opened[1] {
		idx := c.Active()
		m["lastPath"] = Protocol(idx)
		m["lastFamily"] = p.Family(idx)
	}
	if len(p.paths) == 2 {
		ready := c.OpenedPaths()
		for i, ok := range ready {
			m[p.Family(i)+"_"+Protocol(i)] = ok
		}
	}
	return m
}
