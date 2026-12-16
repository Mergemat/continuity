package relay

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Mergemat/continuity/internal/ports"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type udpLink struct {
	h2            *h2Pipe
	h2Path        *http.Transport
	other         string
	otherReady    bool
	repair        bool
	pool          *udpPool
	path          *udpTransport
	remote        string
	epoch         uint64
	conn          *quic.Conn
	stream        *http3.RequestStream
	handle        string
	sender        packetSender
	failed        chan struct{}
	writes        atomic.Int32
	lastSendRX    atomic.Uint64
	lastSendBytes atomic.Uint64
}

// A send can block in QUIC's connection-wide datagram queue even after
// its HTTP stream is canceled. Track all writers, including feedback,
// so a confirmed silent transport can be closed on a stalled handover.
func (l *udpLink) SendDatagram(b []byte) error {
	l.writes.Add(1)
	defer l.writes.Add(-1)
	return l.stream.SendDatagram(b)
}

func (l *udpLink) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return l.stream.ReceiveDatagram(ctx)
}

func (l *udpLink) control(kind byte, wait time.Duration) error {
	if w := l.sender.records; w != nil {
		return w.control(kind, wait)
	}
	if err := l.stream.SetWriteDeadline(time.Now().Add(wait)); err != nil {
		return err
	}
	_, err := l.stream.Write([]byte{kind})
	return err
}

func (l *udpLink) fail() {
	select {
	case l.failed <- struct{}{}:
	default:
	}
}
func openUDP(parent context.Context, cfg *tls.Config, remote, handle string, epoch uint64, device string) (*udpLink, error) {
	return (*udpPool)(nil).open(parent, cfg, remote, handle, epoch, device)
}

func (p *udpPool) open(parent context.Context, cfg *tls.Config, remote, handle string, epoch uint64, device string) (*udpLink, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	var path *udpTransport
	var err error
	if p == nil {
		path = &udpTransport{}
		path.conn, path.h3, err = dialUDPPath(ctx, cfg, remote, device, 0)
	} else {
		if cfg != p.cfg || device != p.device {
			return nil, ErrDenied
		}
		path, err = p.acquire(ctx, remote)
	}
	if err != nil {
		return nil, err
	}
	return p.attach(ctx, path, remote, handle, epoch, "")
}

func (p *udpPool) attach(ctx context.Context, path *udpTransport, remote, handle string, epoch uint64, openID string) (*udpLink, error) {
	s, err := path.h3.OpenRequestStream(ctx)
	if err != nil {
		if p == nil {
			path.conn.CloseWithError(0, "")
		} else if ctx.Err() == nil {
			p.retire(remote, path)
		}
		return nil, err
	}
	link := &udpLink{conn: path.conn, stream: s, pool: p, path: path, remote: remote, sender: packetSender{stream: s}, failed: make(chan struct{}, 1)}
	stop := context.AfterFunc(ctx, func() { s.CancelRead(0); s.CancelWrite(0) })
	ok := false
	defer func() {
		stop()
		if !ok {
			link.close(false)
		}
	}()
	deadline, _ := ctx.Deadline()
	s.SetDeadline(deadline)
	req, err := http.NewRequest(http.MethodConnect, "https://"+remote+udpPath, nil)
	if err != nil {
		return nil, err
	}
	req.Proto = udpProtocol
	ordered := p != nil && p.ordered
	if ordered {
		req.Header.Set(deliveryHeader, deliveryVersion)
	}
	retry := p != nil && p.retry
	if retry {
		req.Header.Set(repairHeader, retryVersion)
	} else if p != nil && p.repair {
		req.Header.Set(repairHeader, repairVersion)
	}
	setUDPResume(req.Header, handle, epoch, openID)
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
	if stream, valid := requestedDelivery(res.Header); !valid || stream != ordered {
		return nil, ErrDenied
	}
	if ordered {
		link.sender.records = &recordWriter{stream: s}
	}
	if v := res.Header.Values(repairHeader); retry {
		if len(v) != 1 || v[0] != retryVersion {
			return nil, ErrDenied
		}
		link.sender.retry = newRetryPeer()
	} else if len(v) > 0 {
		if p == nil || !p.repair || len(v) != 1 || v[0] != repairVersion {
			return nil, ErrDenied
		}
		link.repair = true
	}
	got := res.Header.Get(sessionHeader)
	if ((ordered || retry) && handle != "" && got == "") || len(res.Header.Values(sessionHeader)) > 1 || (got != "" && !validHandle(got)) || (epoch != 0 && got != handle) || (handle == "" && got != "") {
		return nil, ErrDenied
	}
	if !stop() {
		return nil, ctx.Err()
	}
	s.SetDeadline(time.Time{})
	if p != nil {
		p.mu.Lock()
		if p.paths[remote] == path {
			p.preferred = remote
			p.preferH2 = false
		}
		p.mu.Unlock()
	}
	link.epoch = epoch
	link.handle = got
	if got != "" && !ordered {
		link.sender.stream = link
	}
	ok = true
	return link, nil
}

type udpClient struct {
	// Only the activity loop samples the outer, potentially shared path.
	maxQUICSmoothedRTT                                   time.Duration
	ordered, protected, h2Used, selective                bool
	retrySent, retryRequested, retryReceived, retryExtra uint64
	parity, recovered, extraBytes                        uint64
	pool                                                 *udpPool
	extra                                                ports.Set
	receive                                              func(netip.AddrPort, []byte) error
	local                                                *net.UDPConn
	peer                                                 atomic.Pointer[netip.AddrPort]
	current                                              atomic.Pointer[udpLink]
	sent, received, dropped                              atomic.Uint64
	split                                                atomic.Uint64
	joined, unpaired                                     uint64 // Only the current receive worker writes these.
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
	if config.AlternateRemote != "" {
		// Keep the transport alive while a closing association sends its release.
		c.pool = newUDPPool(parent, cfg, config.Interface)
		defer c.pool.close()
	}
	session := udpStats{started: time.Now()}
	if config.Stats {
		defer session.log(&c)
	}
	link, err := session.open(ctx, cfg, config, c.pool)
	if err != nil {
		socksReply(control, 5)
		return
	}
	response := udpHeader(nil, local.LocalAddr().(*net.UDPAddr).AddrPort())
	response[0] = 5
	if _, err = control.Write(response); err != nil {
		link.close(false)
		return
	}
	session.established = true
	var workers sync.WaitGroup
	workers.Go(func() {
		var b [1]byte
		control.Read(b[:])
		cancel()
	})
	session.resumes, session.stalls, session.alternate = c.maintain(ctx, config, link, func() {
		workers.Go(func() { c.readLocal(ctx, expected); cancel() })
	})

	cancel()
	local.Close()
	control.Close()
	workers.Wait()
}

// Capture receive progress after the latest completed application write.
// A reply observed earlier in the same polling interval cannot clear it.
// This avoids an extra probe after every healthy HTTP/3 burst.
func (c *udpClient) noteSent(l *udpLink) {
	if l.conn != nil && l.handle != "" {
		stats := l.conn.ConnectionStats()
		l.lastSendBytes.Store(stats.BytesReceived)
		l.lastSendRX.Store(stats.PacketsReceived)
	}
	c.sent.Add(1)
}

// QUIC counts bytes on arrival but may deliver a reply to the application
// before counting its packet. Finishing that packet after the next write
// cannot establish progress. Bytes alone can include discarded packets.
func (l *udpLink) progressedAfterSend(packets, bytes uint64) bool {
	prevPackets, prevBytes := l.lastSendRX.Load(), l.lastSendBytes.Load()
	return prevPackets != 0 && prevBytes != 0 && packets > prevPackets && bytes > prevBytes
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
		c.noteSent(link)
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
	rxCtx, cancelRX := context.WithCancel(ctx)
	var probeRX uint64
	if l.sender.records == nil {
		if r := l.sender.retry; r != nil {
			c.selective = true
			workers.Go(func() { r.run(rxCtx, &l.sender) })
		}
		workers.Go(func() {
			var a assembler
			a.retry = l.sender.retry
			if l.repair {
				a.repair = new(repairDecoder)
				c.protected = true
			}
			a.receivePackets(rxCtx, l.stream, c.extra, c.deliver)
			if d := a.repair; d != nil {
				c.parity += d.parity
				c.recovered += d.recovered
				c.extraBytes += d.extraBytes
			}
			c.joined += a.joined
			c.unpaired += a.halves - 2*a.joined
			l.fail()
		})
	} else {
		c.ordered = true
		c.h2Used = c.h2Used || l.h2 != nil
	}
	pong := make(chan struct{}, 1)
	ended := make(chan struct{})
	workers.Go(func() {
		defer close(ended)
		var b [maxPacket]byte
		var reader io.Reader = l.stream
		if l.h2 != nil {
			reader = l.h2
		}
		for {
			if l.sender.records != nil {
				kind, packet, err := readRecord(reader, b[:])
				if err != nil {
					return
				}
				if kind == recordData {
					src, payload, ok := parseGrantedUDP(packet, c.extra)
					if !ok {
						return
					}
					c.deliver(src, packet, payload)
					continue
				}
				if kind != recordProbe {
					return
				}
			} else if n, err := l.stream.Read(b[:1]); err != nil || n != 1 || b[0] != recordProbe {
				return
			}
			if l.handle == "" {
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
			if l.control(recordRelease, 150*time.Millisecond) == nil {
				select {
				case <-ended:
				case <-time.After(150 * time.Millisecond):
				}
			}
		}
		cancelRX()
		l.close(stalled)
		// Closing a stream alone cannot release a blocked QUIC datagram
		// writer. Retire the underlying connection only after a failed
		// probe with no receive progress, and only if a writer remains.
		if stalled && l.pool != nil && l.conn != nil && l.writes.Load() > 0 && l.conn.ConnectionStats().PacketsReceived == probeRX {
			l.conn.CloseWithError(0, "")
		}
		workers.Wait()
		if r := l.sender.retry; r != nil {
			c.retrySent += r.repeats.Load()
			c.retryRequested += r.asked.Load()
			c.retryReceived += r.recovered.Load()
			c.retryExtra += r.overhead.Load()
		}
	}()
	var tick <-chan time.Time
	if l.handle != "" {
		interval := 150 * time.Millisecond
		if l.h2 != nil {
			interval = time.Second
		}
		t := time.NewTicker(interval)
		defer t.Stop()
		tick = t.C
	}
	activity := func() (packets, bytes uint64) {
		if l.h2 != nil {
			return c.received.Load(), 0
		}
		stats := l.conn.ConnectionStats()
		c.maxQUICSmoothedRTT = max(c.maxQUICSmoothedRTT, stats.SmoothedRTT)
		return stats.PacketsReceived, stats.BytesReceived
	}
	rx, _ := activity()
	var timeout, early <-chan time.Time
	var checked <-chan bool
	var stopCheck context.CancelFunc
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
		case <-early:
			// A single quiet application write is normal. Ask the other
			// family only if new data is still flowing into a silent H2
			// attachment, without changing the ordinary probe deadline.
			early = nil
			if c.sent.Load() == sent || c.received.Load() != probeRX || len(pong) != 0 || ctx.Err() != nil {
				continue
			}
			// The early check must never start a new QUIC handshake.
			// A cold or stale alternate still gets the normal deadline.
			p := l.pool
			p.mu.Lock()
			if !p.warm(l.other) {
				p.mu.Unlock()
				continue
			}
			tr := p.paths[l.other].h3
			p.mu.Unlock()
			result := make(chan bool, 1)
			checked = result
			probe, cancel := context.WithTimeout(rxCtx, 1400*time.Millisecond)
			stopCheck = cancel
			workers.Go(func() {
				defer cancel()
				result <- l.pool.pinned.CheckAlternateStream(probe, l.remote, tr)
			})
		case ok := <-checked:
			checked, stopCheck = nil, nil
			if !ok || ctx.Err() != nil || c.received.Load() != probeRX {
				continue
			}
			select {
			case <-pong:
				timeout = nil
			default:
				l.otherReady = true
				return true
			}
		case <-pong:
			if stopCheck != nil {
				stopCheck()
				stopCheck = nil
			}
			checked, early = nil, nil
			if timeout == nil {
				return false
			}
			timeout = nil
		case <-tick:
			received, receivedBytes := activity()
			now := c.sent.Load()
			blocked := l.writes.Load() > 0
			if l.conn != nil && now != sent && !blocked && l.progressedAfterSend(received, receivedBytes) {
				sent = now
			}
			if timeout == nil && (now != sent || blocked) && received == rx {
				probeRX = received
				wait := 3 * time.Second
				if l.h2 == nil {
					wait = udpProbeTimeout(l.path)
				}
				if l.control(recordProbe, wait) != nil {
					return true
				}
				timeout = time.After(wait)
				if l.h2 != nil && l.other != "" {
					early = time.After(wait / 2)
				}
				sent = now
			}
			// Earlier replies and activity during an outstanding probe
			// must not discard a later write from this sampling interval.
			rx = received
		}
	}
}

type udpResumeBudget struct{ recent []time.Time }

// A managed publication replaces the checked pool for all active
// flows. Following it once per attachment does not consume or reset the
// allowance for failures on the same uplink. openSession checks the
// publication again and keeps its two-attempt and six-second limits.
func (b *udpResumeBudget) allow(attached *udpPool, config ClientConfig, now time.Time) bool {
	if attached != nil && attached.current != nil {
		n, err := attached.published(config)
		if err != nil {
			return false
		}
		if n.udp != attached {
			return true
		}
	}
	for len(b.recent) > 0 && now.Sub(b.recent[0]) > time.Minute {
		b.recent = b.recent[1:]
	}
	if len(b.recent) >= 6 {
		return false
	}
	b.recent = append(b.recent, now)
	return true
}

// Both the local adapter and packet core reuse the same authenticated
// attachment and recovery budget. Each flow owns its destination sockets.
func (c *udpClient) maintain(ctx context.Context, config ClientConfig, link *udpLink, onReady func()) (resumes, stalls int, alternate bool) {
	var budget udpResumeBudget
	for {
		alternate = link.remote == config.AlternateRemote
		baseline := c.sent.Load()
		link.other = config.AlternateRemote
		if alternate {
			link.other = config.Remote
		}
		link.sender.split = &c.split
		c.current.Store(link)
		if resumes == 0 {
			onReady()
		}
		stalled := c.run(ctx, link, baseline)
		if stalled {
			stalls++
		}
		if link.handle == "" || ctx.Err() != nil {
			break
		}
		if !budget.allow(link.pool, config, time.Now()) {
			break
		}
		next, err := c.pool.openSession(ctx, config, link, nil)
		if err != nil {
			break
		}
		link = next
		resumes++
	}
	return
}

// Only closed categories reach diagnostics. Transport errors can contain
// remote addresses, stream details or certificate identities.
func udpFailure(err error) string {
	var n net.Error
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrDenied):
		return "denied"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &n) && n.Timeout():
		return "timeout"
	default:
		return "transport"
	}
}

// The packet reader is the only writer. The final summary is emitted
// after it has stopped. No address or packet content enters this sample.
type udpIngressStats struct {
	reads, received, dropped, closed, pending, slow uint64
	maxWait, queueWait                              time.Duration
}

func (s *udpIngressStats) sample(conn net.Conn) {
	if source, ok := conn.(interface{ MaxUDPQueueWait() time.Duration }); ok {
		s.queueWait = max(0, source.MaxUDPQueueWait())
	}
	if source, ok := conn.(interface {
		UDPIngress() (uint64, uint64, uint64)
	}); ok {
		s.received, s.dropped, s.closed = source.UDPIngress()
		// PacketsReceived includes failed admissions. Read counters and
		// endpoint counters can advance independently at shutdown.
		s.pending = s.received
		for _, n := range []uint64{s.dropped, s.closed, s.reads} {
			s.pending -= min(s.pending, n)
		}
	}
}

func (s *udpIngressStats) observe(wait time.Duration) {
	s.maxWait = max(s.maxWait, wait)
	if wait >= 100*time.Millisecond {
		s.slow++
	}
}

type udpStats struct {
	ingress                           udpIngressStats
	setupFailure, retryCause          string
	started                           time.Time
	setup                             time.Duration
	initialAlternate, openRetry       bool
	established, alternate, resumable bool
	resumes, stalls                   int
}

func (s *udpStats) log(c *udpClient) {
	json.NewEncoder(os.Stderr).Encode(s.report(c))
}
func (s *udpStats) report(c *udpClient) map[string]any {
	report := map[string]any{
		"setupFailure": s.setupFailure, "retryCause": s.retryCause,
		"udp": true, "established": s.established, "alternate": s.alternate,
		"setupMs": s.setup.Milliseconds(), "initialAlternate": s.initialAlternate, "openRetry": s.openRetry,
		"durationMs": time.Since(s.started).Milliseconds(), "sent": c.sent.Load(),
		"received": c.received.Load(), "localDrops": c.dropped.Load(),
		"udpIngressReceived": s.ingress.received, "udpIngressRead": s.ingress.reads,
		"udpIngressDropped": s.ingress.dropped, "udpIngressClosed": s.ingress.closed, "udpIngressPending": s.ingress.pending,
		"udpSlowSends": s.ingress.slow, "maxUDPSendWaitMs": s.ingress.maxWait.Milliseconds(), "maxUDPQueueWaitMs": s.ingress.queueWait.Milliseconds(),
		"udpRetry": c.selective, "retrySent": c.retrySent, "retryRequested": c.retryRequested, "retryReceived": c.retryReceived, "retryExtraBytes": c.retryExtra,
		"udpStreamH2": c.h2Used, "udpStream": c.ordered, "udpRepair": c.protected, "parityReceived": c.parity, "recovered": c.recovered, "repairBytesReceived": c.extraBytes,
		"splitSent": c.split.Load(), "reassembled": c.joined, "unpairedFragments": c.unpaired,
		"resumes": s.resumes, "stalls": s.stalls, "resumable": s.resumable,
	}
	if ms := c.maxQUICSmoothedRTT.Milliseconds(); ms > 0 {
		report["maxQUICSmoothedRTTMs"] = ms
	}
	return report
}
func (s *udpStats) open(ctx context.Context, cfg *tls.Config, config ClientConfig, pool *udpPool) (result *udpLink, err error) {
	defer func() { s.setup = time.Since(s.started); s.setupFailure = udpFailure(err) }()
	if pool == nil && config.AlternateRemote == "" {
		return pool.open(ctx, cfg, config.Remote, "", 0, config.Interface)
	}
	if pool == nil || pool.cfg != cfg || pool.device != config.Interface {
		return nil, ErrDenied
	}
	l, err := pool.openSession(ctx, config, nil, s)
	if err == nil {
		s.alternate = l.remote == config.AlternateRemote
		s.initialAlternate = s.alternate
		s.resumable = validHandle(l.handle)
	}
	return l, err
}
