package relay

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type udpLink struct {
	conn   *quic.Conn
	stream *http3.RequestStream
	handle string
	sender packetSender
	failed chan struct{}
}

func (l *udpLink) fail() {
	select {
	case l.failed <- struct{}{}:
	default:
	}
}
func openUDP(parent context.Context, cfg *tls.Config, remote, handle string, epoch uint64, device string) (*udpLink, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	addr, err := netip.ParseAddrPort(remote)
	if err != nil {
		return nil, err
	}
	tlsConfig := cfg.Clone()
	tlsConfig.ServerName = addr.Addr().Unmap().String()
	tlsConfig.NextProtos = []string{http3.NextProtoH3}
	conn, err := dialUDPLink(ctx, addr, tlsConfig, device)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			conn.CloseWithError(0, "")
		}
	}()
	tr := http3.Transport{EnableDatagrams: true, DisableCompression: true, MaxResponseHeaderBytes: 8192}
	h := tr.NewClientConn(conn)
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-h.Context().Done():
		return nil, h.Context().Err()
	case <-h.ReceivedSettings():
	}
	if !h.Settings().EnableExtendedConnect || !h.Settings().EnableDatagrams {
		return nil, ErrDenied
	}
	s, err := h.OpenRequestStream(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(parent, func() { conn.CloseWithError(0, "") })
	defer stop()
	deadline, _ := ctx.Deadline()
	s.SetDeadline(deadline)
	req, err := http.NewRequest(http.MethodConnect, "https://"+remote+udpPath, nil)
	if err != nil {
		return nil, err
	}
	req.Proto = udpProtocol
	if handle != "" {
		req.Header.Set(sessionHeader, handle)
	}
	if epoch != 0 {
		req.Header.Set(epochHeader, strconv.FormatUint(epoch, 10))
	}
	if err = s.SendRequestHeader(req); err != nil {
		return nil, err
	}
	res, err := s.ReadResponse()
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, ErrDenied
	}
	got := res.Header.Get(sessionHeader)
	if len(res.Header.Values(sessionHeader)) > 1 || (got != "" && !validHandle(got)) || (epoch != 0 && got != handle) || (handle == "" && got != "") {
		return nil, ErrDenied
	}
	s.SetDeadline(time.Time{})
	ok = true
	return &udpLink{conn: conn, stream: s, handle: got, sender: packetSender{stream: s}, failed: make(chan struct{}, 1)}, nil
}

type udpClient struct {
	receive                 func(netip.AddrPort, []byte) error
	local                   *net.UDPConn
	peer                    atomic.Pointer[netip.AddrPort]
	current                 atomic.Pointer[udpLink]
	sent, received, dropped atomic.Uint64
}

func associate(parent context.Context, control net.Conn, expected netip.AddrPort, cfg *tls.Config, config ClientConfig) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	local, err := net.ListenUDP("udp", &net.UDPAddr{IP: control.LocalAddr().(*net.TCPAddr).IP})
	if err != nil {
		socksReply(control, 1)
		return
	}
	defer local.Close()
	c := udpClient{local: local}
	session := udpStats{started: time.Now()}
	if config.Stats {
		defer session.log(&c)
	}
	link, err := session.open(ctx, cfg, config)
	if err != nil {
		socksReply(control, 5)
		return
	}
	response := udpHeader(nil, local.LocalAddr().(*net.UDPAddr).AddrPort())
	response[0] = 5
	if _, err = control.Write(response); err != nil {
		link.conn.CloseWithError(0, "")
		return
	}
	session.established = true
	var workers sync.WaitGroup
	workers.Go(func() {
		var b [1]byte
		control.Read(b[:])
		cancel()
	})
	session.resumes, session.stalls, session.alternate = c.maintain(ctx, cfg, config, link, session.alternate, func() {
		workers.Go(func() { c.readLocal(ctx, expected); cancel() })
	})

	cancel()
	local.Close()
	control.Close()
	workers.Wait()
}

func (c *udpClient) readLocal(ctx context.Context, expected netip.AddrPort) {
	var buf [maxPacket + 1]byte
	for ctx.Err() == nil {
		n, from, err := c.local.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			return
		}
		if from.Addr().Unmap() != expected.Addr() || (expected.Port() != 0 && from.Port() != expected.Port()) {
			c.dropped.Add(1)
			continue
		}
		if _, _, ok := parseUDP(buf[:n]); !ok {
			c.dropped.Add(1)
			continue
		}
		if c.peer.Load() == nil {
			expected = from
			c.peer.Store(&expected)
		}
		link := c.current.Load()
		if link == nil {
			c.dropped.Add(1)
			continue
		}
		if link.sender.send(buf[:n]) != nil {
			c.dropped.Add(1)
			link.fail()
			continue
		}
		c.sent.Add(1)
	}
}

func (c *udpClient) deliver(src netip.AddrPort, packet, payload []byte) {
	if c.receive != nil {
		if c.receive(src, payload) != nil {
			c.dropped.Add(1)
		} else {
			c.received.Add(1)
		}
		return
	}
	if p := c.peer.Load(); p != nil {
		if _, err := c.local.WriteToUDPAddrPort(packet, *p); err == nil {
			c.received.Add(1)
		} else {
			c.dropped.Add(1)
		}
	}
}

// Only test reachability when the application has submitted packets but
// the outer connection went quiet. A silent destination alone is normal.
func (c *udpClient) run(ctx context.Context, l *udpLink, sent uint64) (stalled bool) {
	var workers sync.WaitGroup
	workers.Go(func() { receivePackets(ctx, l.stream, c.deliver); l.fail() })
	pong := make(chan struct{}, 1)
	ended := make(chan struct{})
	workers.Go(func() {
		defer close(ended)
		var b [1]byte
		for {
			n, err := l.stream.Read(b[:])
			if err != nil || n != 1 || b[0] != 1 || l.handle == "" {
				return
			}
			select {
			case pong <- struct{}{}:
			default:
				return
			}
		}
	})
	defer func() {
		c.current.Store(nil)
		if ctx.Err() != nil && l.handle != "" {
			// Give the gateway a short opportunity to release the slot immediately.
			l.stream.SetWriteDeadline(time.Now().Add(150 * time.Millisecond))
			if _, err := l.stream.Write([]byte{0}); err == nil {
				select {
				case <-ended:
				case <-time.After(150 * time.Millisecond):
				}
			}
		}
		l.conn.CloseWithError(0, "")
		workers.Wait()
	}()
	var tick <-chan time.Time
	if l.handle != "" {
		t := time.NewTicker(150 * time.Millisecond)
		defer t.Stop()
		tick = t.C
	}
	rx := l.conn.ConnectionStats().PacketsReceived
	var timeout <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return false
		case <-ended:
			return false
		case <-l.failed:
			return false
		case <-timeout:
			return true
		case <-pong:
			if timeout == nil {
				return false
			}
			timeout = nil
		case <-tick:
			stats := l.conn.ConnectionStats()
			now := c.sent.Load()
			if timeout == nil && now != sent && stats.PacketsReceived == rx {
				wait := min(4*time.Second, max(550*time.Millisecond, 4*stats.SmoothedRTT+8*stats.MeanDeviation))
				l.stream.SetWriteDeadline(time.Now().Add(wait))
				if _, err := l.stream.Write([]byte{1}); err != nil {
					return true
				}
				timeout = time.After(wait)
			}
			sent, rx = now, stats.PacketsReceived
		}
	}
}

// Both the local adapter and packet core reuse the same authenticated
// attachment and recovery budget. Each flow owns its destination sockets.
func (c *udpClient) maintain(ctx context.Context, cfg *tls.Config, config ClientConfig, link *udpLink, alt bool, onReady func()) (resumes, stalls int, alternate bool) {
	alternate = alt
	handle := link.handle
	var err error
	var epoch uint64
	var recent []time.Time
	for {
		baseline := c.sent.Load()
		c.current.Store(link)
		if epoch == 0 {
			onReady()
		}
		stalled := c.run(ctx, link, baseline)
		if stalled {
			stalls++
		}
		if handle == "" || ctx.Err() != nil {
			break
		}
		now := time.Now()
		for len(recent) > 0 && now.Sub(recent[0]) > time.Minute {
			recent = recent[1:]
		}
		if len(recent) >= 6 {
			break
		}
		recent = append(recent, now)
		// Prefer the other family, then the original if the backup is down.
		// Every attempt gets a higher epoch even if the prior response was lost.
		for range 2 {
			epoch++
			alternate = !alternate
			remote := config.Remote
			if alternate {
				remote = config.AlternateRemote
			}
			link, err = openUDP(ctx, cfg, remote, handle, epoch, config.Interface)
			if err == nil || err == ErrDenied || ctx.Err() != nil {
				break
			}
		}
		if err != nil {
			break
		}
		resumes++
	}
	return
}

type udpStats struct {
	started                           time.Time
	established, alternate, resumable bool
	resumes, stalls                   int
}

func (s *udpStats) log(c *udpClient) {
	json.NewEncoder(os.Stderr).Encode(map[string]any{
		"udp": true, "established": s.established, "alternate": s.alternate,
		"durationMs": time.Since(s.started).Milliseconds(), "sent": c.sent.Load(),
		"received": c.received.Load(), "localDrops": c.dropped.Load(),
		"resumes": s.resumes, "stalls": s.stalls, "resumable": s.resumable,
	})
}
func (s *udpStats) open(ctx context.Context, cfg *tls.Config, config ClientConfig) (*udpLink, error) {
	handle := ""
	if config.AlternateRemote != "" {
		handle = "new"
	}
	l, err := openUDP(ctx, cfg, config.Remote, handle, 0, config.Interface)
	if err != nil && err != ErrDenied && handle != "" && ctx.Err() == nil {
		s.alternate = true
		l, err = openUDP(ctx, cfg, config.AlternateRemote, handle, 0, config.Interface)
	}
	if err == nil {
		s.resumable = validHandle(l.handle)
	}
	return l, err
}
