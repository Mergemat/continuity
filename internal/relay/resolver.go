package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// These destinations only exist inside the packet interface. No local
// socket is opened. DoH is bound to one public IP with a matching TLS SAN.
var linkDNS4 = netip.MustParseAddrPort("169.254.10.1:53")
var dns4 = netip.MustParseAddrPort("192.0.2.53:53")
var dns6 = netip.MustParseAddrPort("[2001:db8::53]:53")

const dnsType = "application/dns-message"

type resolver struct {
	current   func() *Native // set before the first lookup, immutable thereafter
	url       string
	transport *http.Transport
	cancel    context.CancelFunc
	mu        sync.Mutex
	closed    bool
	workers   sync.WaitGroup
}

// The pipe carries an inner TLS session. A resolver reconnect must go
// through Exchange too, even if the gateway or local network is down.
type pipe struct{ net.Conn }

func (p pipe) CloseWrite() error { return p.Close() }

// ValidResolverIP applies the same destination policy during setup and
// packet startup. The resolver must be a native IPv4 or IPv6 address.
func ValidResolverIP(ip netip.Addr) bool {
	return !ip.Is4In6() && public(ip)
}

func (n *Native) setupDNS(parent context.Context, ip string) error {
	if ip == "" {
		return nil
	}
	address, err := netip.ParseAddr(ip)
	if err != nil || !ValidResolverIP(address) {
		return errors.New("dns_https_ip requires a public IP literal")
	}
	target := netip.AddrPortFrom(address, 443).String()
	ctx, cancel := context.WithCancel(parent)
	d := &resolver{url: "https://" + target + "/dns-query", cancel: cancel, current: func() *Native { return n }}
	d.transport = &http.Transport{
		ForceAttemptHTTP2: true, MaxConnsPerHost: 2, MaxIdleConnsPerHost: 2,
		IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 7 * time.Second,
		MaxResponseHeaderBytes: 16384, DisableCompression: true,
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			d.mu.Lock()
			defer d.mu.Unlock()
			if addr != target || ctx.Err() != nil || dialCtx.Err() != nil || d.closed {
				return nil, ErrDenied
			}
			// Fresh inner TLS connections start on the published pool.
			// Existing ones resume the same exchange, never a second POST.
			cur := d.current()
			if cur == nil || cur.dns != d || cur.pool == nil && cur.session == nil || cur.next != nil && cur.uplink.Load() == nil {
				return nil, ErrDenied
			}
			a, b := net.Pipe()
			if cur.session != nil {
				d.workers.Go(func() { cur.forward(ctx, pipe{b}, netip.AddrPortFrom(address, 443), false) })
				return a, nil
			}
			c := cur.pool.Client(8 * time.Second)
			if cur.next != nil {
				c.FollowUplink(cur.next, cur.retired)
			}
			c.Stall = 3 * time.Second
			d.workers.Go(func() { c.Connect(ctx, pipe{b}, target, nil) })
			return a, nil
		},
	}
	n.dns = d
	return nil
}
func (d *resolver) close() {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
	d.cancel()
	d.transport.CloseIdleConnections()
	d.workers.Wait()
}
func (d *resolver) lookup(ctx context.Context, query []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", d.url, bytes.NewReader(bytes.Clone(query)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", dnsType)
	req.Header.Set("Content-Type", dnsType)
	// RoundTrip never follows a redirect or consults proxy environment variables.
	res, err := d.transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != dnsType {
		return nil, ErrDenied
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 65536))
	if err != nil || len(b) > 65535 {
		return nil, ErrDenied
	}
	return b, nil
}

func question(b []byte, response bool) (dnsmessage.Header, dnsmessage.Question, error) {
	var parser dnsmessage.Parser
	h, err := parser.Start(b)
	if err != nil || h.Response != response || h.OpCode != 0 || binary.BigEndian.Uint16(b[4:]) != 1 {
		return h, dnsmessage.Question{}, ErrDenied
	}
	q, err := parser.Question()
	if err != nil || q.Class != dnsmessage.ClassINET || parser.SkipAllQuestions() != nil || parser.SkipAllAnswers() != nil || parser.SkipAllAuthorities() != nil || parser.SkipAllAdditionals() != nil {
		return h, q, ErrDenied
	}
	return h, q, nil
}

func (d *resolver) answer(parent context.Context, b []byte, udp bool) []byte {
	h, q, err := question(b, false)
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	out, err := d.lookup(ctx, b)
	rh, rq, parseErr := question(out, true)
	bad := err != nil || parseErr != nil || rh.ID != h.ID || rq != q
	limit := 512
	if udp && !bad && len(out) > limit {
		var p dnsmessage.Parser
		p.Start(b)
		if p.SkipAllQuestions() == nil && p.SkipAllAnswers() == nil && p.SkipAllAuthorities() == nil {
			if opt, e := p.AdditionalHeader(); e == nil && opt.Type == dnsmessage.TypeOPT {
				limit = max(512, min(1232, int(opt.Class)))
			}
		}
	}
	if !bad && (!udp || len(out) <= limit) {
		return out
	}
	// A short TC reply lets the application retry with TCP. Never pass
	// malformed or unrelated upstream data to another question.
	reply := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true, Truncated: !bad}, Questions: []dnsmessage.Question{q}}
	if bad {
		reply.RCode = dnsmessage.RCodeServerFailure
	}
	out, _ = reply.Pack()
	return out
}

func (d *resolver) serve(ctx context.Context, c net.Conn, udp bool) {
	var size [2]byte
	var buf [4097]byte
	wait := 5 * time.Second
	for ctx.Err() == nil {
		c.SetReadDeadline(time.Now().Add(wait))
		var n int
		var err error
		if udp {
			n, err = c.Read(buf[:])
		} else {
			if _, err = io.ReadFull(c, size[:]); err != nil {
				return
			}
			n = int(binary.BigEndian.Uint16(size[:]))
			if n > 0 && n < len(buf) {
				_, err = io.ReadFull(c, buf[:n])
			}
		}
		if err != nil || n < 12 || n >= len(buf) {
			return
		}
		out := d.answer(ctx, buf[:n], udp)
		if len(out) == 0 {
			return
		}
		if !udp {
			out = append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)
		}
		c.SetWriteDeadline(time.Now().Add(time.Second))
		if n, err = c.Write(out); err != nil || n != len(out) {
			return
		}
		// UDP clients commonly allocate a new source port per query. Drain
		// any queued packets, then release the flow quickly.
		if udp {
			wait = 150 * time.Millisecond
		}
	}
}
