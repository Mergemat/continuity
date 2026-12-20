package relay

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	sessionHeader = "Continuity-Downloads"
	modeHeader    = "Continuity-Download-Mode"
	stripedMode   = "stripe8-2048"
	historyHeader = "Continuity-Download-History"
	historySize   = "4096"
	streamHeader  = "Continuity-Stream"
	receiptHeader = "Continuity-Download-Receipt"
	dataReceipt   = "data-v1"
	streamPrefix  = 8
	sessionIdle   = 15 * time.Second
)

// A single authenticated datagram link belongs to one TLS connection.
// Zero is reserved for the session challenge. Stream identifiers are never
// reused on the same connection, including after a rejected OPEN.
type downloadPipe struct {
	id   uint64
	link *datagramLink
}

func (p downloadPipe) write(data []byte) error {
	if p.id == 0 || len(data) > datagramPayload-streamPrefix {
		return ErrDenied
	}
	var packet [datagramPayload]byte
	binary.BigEndian.PutUint64(packet[:], p.id)
	copy(packet[streamPrefix:], data)
	return p.link.write(packet[:streamPrefix+len(data)])
}

type downloadSession struct {
	path       downloadPath
	link       *datagramLink
	streams    sync.Map // uint64 -> *downloadSender
	validUntil atomic.Int64
}

func (s *downloadSession) valid() bool {
	return time.Since(s.link.since) < time.Duration(s.validUntil.Load())
}

func (s *downloadSession) confirm() {
	s.validUntil.Store(int64(time.Since(s.link.since) + sessionIdle))
}

func (s *downloadSession) add(w http.ResponseWriter, r *http.Request) (*downloadSender, func()) {
	raw := r.Header.Get(streamHeader)
	id, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || id == 0 || !headerIs(r.Header, streamHeader, strconv.FormatUint(id, 10)) {
		return nil, func() {}
	}
	// Omit the stream grant to use the existing ordered transport.
	if !s.path.available(time.Now()) {
		return nil, func() {}
	}
	sender := newDownloadSender(downloadPipe{id, s.link}, &s.path)
	if _, exists := s.streams.LoadOrStore(id, sender); exists {
		return nil, func() {}
	}
	if s.valid() {
		sender.activate()
	}
	w.Header().Set(streamHeader, raw)
	return sender, func() { s.streams.Delete(id) }
}

func (h *datagramHub) grant(conn *connection, r *http.Request, w http.ResponseWriter) {
	conn.offer.Do(func() {
		addr, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			return
		}
		var token [16]byte
		rand.Read(token[:])
		l, err := newDatagram(r.TLS, token, true)
		if err != nil {
			return
		}
		box := &datagramInbox{ip: addr.Addr().Unmap(), queue: make(chan inboundPacket, 256)}
		if _, exists := h.routes.LoadOrStore(l.id, box); exists {
			return
		}
		s := &downloadSession{link: l}
		s.path.expanded = headerIs(r.Header, modeHeader, stripedMode)
		if s.path.expanded {
			w.Header().Set(modeHeader, stripedMode)
			if headerIs(r.Header, historyHeader, historySize) {
				s.path.history = true
				w.Header().Set(historyHeader, historySize)
			}
		}
		// serveFlow only emits download data after authorization, the
		// destination dial and the successful response header flush.
		if headerIs(r.Header, receiptHeader, dataReceipt) {
			w.Header().Set(receiptHeader, dataReceipt)
		}
		conn.downloads.Store(s)
		w.Header().Set(sessionHeader, base64.RawURLEncoding.EncodeToString(token[:]))
		go func() {
			defer h.routes.Delete(l.id)
			s.run(conn.lifetime, h.socket, box)
		}()
	})
}

func (s *downloadSession) run(ctx context.Context, socket *net.UDPConn, box *datagramInbox) {
	var peer netip.AddrPort
	var challenge [16]byte
	var issued time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-box.queue:
			if peer.IsValid() && msg.src != peer {
				continue
			}
			data, ok := s.link.open(msg.wire)
			if !ok {
				continue
			}
			if len(data) == 0 {
				if !peer.IsValid() {
					peer = msg.src
					s.link.send = func(b []byte) error { _, err := socket.WriteToUDPAddrPort(b, peer); return err }
				}
				var response [datagramPayload]byte
				// A retry on a long path must not invalidate an in-flight echo.
				if issued.IsZero() || time.Since(issued) >= datagramLease {
					rand.Read(challenge[:])
					issued = time.Now()
				}
				copy(response[streamPrefix:], challenge[:])
				s.link.write(response[:])
				continue
			}
			if !peer.IsValid() || len(data) < streamPrefix {
				continue
			}
			id := binary.BigEndian.Uint64(data)
			if id == 0 {
				if len(data) != streamPrefix+16 || issued.IsZero() || time.Since(issued) >= datagramLease || [16]byte(data[streamPrefix:]) != challenge {
					continue
				}
				s.path.validatedAt(issued, time.Now())
				issued = time.Time{}
				s.confirm()
				// During backoff an early echo proves reachability, but
				// cannot restore admission. A positive reply would cancel
				// both scheduled retries on the client.
				if s.path.available(time.Now()) {
					s.link.write(make([]byte, streamPrefix))
				}
				s.streams.Range(func(_, v any) bool { v.(*downloadSender).activate(); return true })
				continue
			}
			if len(data) != streamPrefix+ackSize {
				continue
			}
			if v, found := s.streams.Load(id); found {
				sender := v.(*downloadSender)
				if sender.active.Load() {
					s.confirm()
					sender.control(data[streamPrefix:])
				}
			}
		}
	}
}

type downloadClient struct {
	receipts bool
	expanded bool
	history  bool
	socket   net.Conn
	link     *datagramLink
	next     atomic.Uint64
	streams  sync.Map // uint64 -> *downloadInbox
	expires  atomic.Int64
	closed   atomic.Bool
	done     chan struct{}
}

type downloadInbox struct {
	ready    chan struct{}
	once     sync.Once
	ordered  bool
	path     *flowPathConn
	expanded bool
	history  bool
	pipe     downloadPipe
	queue    chan []byte
}

func (n *Native) openDownloads(ctx context.Context, path *flowPathConn, res *http.Response) {
	value, err := base64.RawURLEncoding.DecodeString(res.Header.Get(sessionHeader))
	if err != nil || len(value) != 16 || len(res.Header.Values(sessionHeader)) != 1 {
		return
	}
	l, err := newDatagram(res.TLS, [16]byte(value), false)
	if err != nil {
		return
	}
	socket, err := n.dialDatagram(ctx, path, l)
	if err != nil {
		return
	}
	client := &downloadClient{
		receipts: headerIs(res.Header, receiptHeader, dataReceipt),
		socket:   socket, link: l, done: make(chan struct{}),
		expanded: headerIs(res.Header, modeHeader, stripedMode),
		history:  headerIs(res.Header, historyHeader, historySize),
	}
	path.downloads = client
	path.h.SetStateHook(func(h *http.ClientConn) {
		if h.Err() != nil {
			socket.Close()
		}
	})
	go client.run()
}

// When a download grant is withheld, recheck even a recently active
// socket. Concurrent opens still share a single probe budget.
func (c *downloadClient) probe(recheck bool) {
	now := int64(time.Since(c.link.since))
	lease := c.expires.Load()
	next := c.link.nextProbe.Load()
	if c.closed.Load() || !recheck && now < lease || now < next || !c.link.nextProbe.CompareAndSwap(next, now+int64(datagramLease)) {
		return
	}
	c.link.write(nil)
	// The first probe, challenge, or echo may be lost. Bound retries to
	// this attempt and never make application traffic wait for validation.
	go func() {
		timer := time.NewTimer(500 * time.Millisecond)
		defer timer.Stop()
		for range 2 {
			select {
			case <-c.done:
				return
			case <-timer.C:
			}
			// A recheck may start with an unexpired lease. Only new
			// evidence of delivery can cancel its retries.
			if c.expires.Load() > lease || c.link.nextProbe.Load() != now+int64(datagramLease) {
				return
			}
			c.link.write(nil)
			timer.Reset(time.Second)
		}
	}()
}

func (c *downloadClient) run() {
	defer close(c.done)
	defer c.socket.Close()
	defer c.closed.Store(true)
	c.probe(false)
	var packet [datagramSize + 1]byte
	for {
		n, err := c.socket.Read(packet[:])
		if err != nil {
			return
		}
		data, ok := c.link.open(packet[:n])
		if !ok || len(data) < streamPrefix {
			continue
		}
		id := binary.BigEndian.Uint64(data)
		if id == 0 {
			if len(data) == datagramPayload {
				c.link.write(data[:streamPrefix+16])
			} else if len(data) == streamPrefix {
				c.expires.Store(int64(time.Since(c.link.since) + sessionIdle/2))
			}
			continue
		}
		if len(data) == streamPrefix {
			continue
		}
		v, found := c.streams.Load(id)
		if !found {
			continue
		}
		c.expires.Store(int64(time.Since(c.link.since) + sessionIdle/2))
		q := v.(*downloadInbox)
		if c.receipts {
			q.receipt(data[streamPrefix:])
		}
		select {
		case q.queue <- append([]byte(nil), data[streamPrefix:]...):
		default:
		}
	}
}

func (c *downloadClient) reserve(req *http.Request, path *flowPathConn) *downloadInbox {
	if c == nil || c.closed.Load() {
		return nil
	}
	id := c.next.Add(1)
	if id == 0 {
		c.socket.Close()
		return nil
	}
	capacity := 64
	if c.expanded {
		capacity = stripeLanes * groupWidth
	}
	q := &downloadInbox{
		expanded: c.expanded, history: c.history, pipe: downloadPipe{id, c.link},
		queue: make(chan []byte, capacity), ready: make(chan struct{}), path: path,
	}
	c.streams.Store(id, q)
	req.Header.Set(streamHeader, strconv.FormatUint(id, 10))
	c.probe(false)
	return q
}

// A data receipt belongs to the authenticated TLS session and a unique
// stream ID. Only the first ordinary record can confirm admission. A
// challenge, parity row, later record or FIN cannot open the upload gate.
func (q *downloadInbox) receipt(p []byte) {
	if len(p) > downloadPrefix && len(p) <= downloadPrefix+downloadPayload && binary.BigEndian.Uint64(p) == 1 {
		q.decide(true)
	}
}

// The HTTP response and the authenticated first record may race. Once
// ordered delivery starts, never reinterpret that stream as plain TLS.
func (q *downloadInbox) decide(ordered bool) bool {
	q.once.Do(func() {
		q.ordered = ordered
		if ordered {
			// The accelerated OPEN watchdog must protect a stream already
			// delivering bytes even if its HTTP headers are still pending.
			q.path.serving.Add(1)
		}
		close(q.ready)
	})
	return q.ordered == ordered
}

// A packet can already hold the inbox when cancellation removes it.
// Resolve a pending decision without releasing the upload gate.
func (q *downloadInbox) retire() {
	q.once.Do(func() {})
	if q.ordered {
		q.path.leaveStream()
	}
}

// A stalled local writer cannot stall the session or another stream.
func (q *downloadInbox) start(ctx context.Context, local io.ReadWriteCloser) (*downloadReceiver, func()) {
	r := &downloadReceiver{local: local, path: q.path, pipe: &q.pipe, expanded: q.expanded, deepHistory: q.history}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if q.ready != nil {
			select {
			case <-ctx.Done():
				return
			case <-q.ready:
				if !q.ordered {
					return
				}
			}
		}
		timer := time.NewTimer(time.Hour)
		defer timer.Stop()
		var due <-chan time.Time
		for {
			select {
			case <-ctx.Done():
				return
			case <-due:
				due = nil
				if r.flushAck() != nil {
					return
				}
			case data := <-q.queue:
				if r.receive(data) != nil {
					return
				}
				// Measure from the first pending receipt. Continuous input must
				// never keep postponing the end of a batch.
				if r.unreported == 0 {
					due = nil
				} else if due == nil {
					timer.Reset(6 * time.Millisecond)
					due = timer.C
				}
			}
		}
	}()
	return r, func() {
		if r.path != nil && !r.reportedAt.IsZero() {
			r.path.activeSlow.CompareAndSwap(r, nil)
		}
		cancel()
		local.Close()
		<-done
	}
}
