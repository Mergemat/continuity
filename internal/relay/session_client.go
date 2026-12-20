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
	"time"

	"github.com/Mergemat/continuity/internal/link"
	"github.com/Mergemat/continuity/internal/ports"
	"github.com/Mergemat/continuity/internal/session"
)

// Keep Go's normal ClientHello and certificate verifier. Check the
// negotiated group in both directions before admitting any flows.
func hybridHandshake(state *tls.ConnectionState) bool {
	if state == nil || state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "h2" || len(state.VerifiedChains) == 0 {
		return false
	}
	switch state.CurveID {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	}
	return false
}

// A sessionClient belongs to one packet profile. Only acquisition is
// serialized. No second socket is warmed up or kept in reserve.
type sessionClient struct {
	ctx       context.Context
	cancel    context.CancelFunc
	gate      chan struct{}
	transport *http.Transport
	addresses []netip.AddrPort
	active    *session.Session
	running   sync.WaitGroup
	lastErr   error
	retryAt   time.Time
}

func newSessionClient(ctx context.Context, d *net.Dialer, cfg *tls.Config, c ClientConfig) (*sessionClient, error) {
	addrs, err := link.SessionAddresses(c.Remote, c.AlternateRemote)
	if err != nil {
		return nil, err
	}
	proto := new(http.Protocols)
	proto.SetHTTP2(true)
	d.KeepAlive = -1
	cfg = cfg.Clone()
	verify := cfg.VerifyConnection
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if verify == nil {
			return ErrDenied
		}
		if err := verify(state); err != nil {
			return err
		}
		if !hybridHandshake(&state) {
			return errors.New("session requires hybrid TLS 1.3 key exchange over HTTP/2")
		}
		return nil
	}
	life, cancel := context.WithCancel(ctx)
	return &sessionClient{ctx: life, cancel: cancel, gate: make(chan struct{}, 1), addresses: addrs,
		transport: &http.Transport{DialContext: d.DialContext, Protocols: proto, TLSClientConfig: cfg,
			DisableCompression: true, MaxResponseHeaderBytes: 8192, HTTP2: &http.HTTP2Config{WriteByteTimeout: 15 * time.Second}}}, nil
}

func (c *sessionClient) close() {
	c.cancel()
	c.gate <- struct{}{}
	defer func() { <-c.gate }()
	if c.active != nil {
		c.active.Close()
	}
	c.running.Wait()
}

// Only aggregate counts go to the local diagnostics stream. The two
// counters have independent owners, joined before Forward returns.
type measuredDatagram struct {
	io.ReadWriteCloser
	sent, received uint64
}

func (c *measuredDatagram) Read(b []byte) (int, error) {
	n, err := c.ReadWriteCloser.Read(b)
	if n > 0 && n <= maxPayload {
		c.sent++
	}
	return n, err
}
func (c *measuredDatagram) Write(b []byte) (int, error) {
	n, err := c.ReadWriteCloser.Write(b)
	if n == len(b) && err == nil {
		c.received++
	}
	return n, err
}

func (n *Native) forward(ctx context.Context, conn io.ReadWriteCloser, dst netip.AddrPort, udp bool) {
	start := time.Now()
	s, err := n.acquire(ctx)
	if n.config.Stats {
		setup := time.Since(start)
		datagrams := &measuredDatagram{ReadWriteCloser: conn}
		if udp {
			conn = datagrams
		}
		defer func() {
			report := map[string]any{"session": true, "durationMs": time.Since(start).Milliseconds(), "setupMs": setup.Milliseconds()}
			if udp {
				report["udp"], report["udpStream"], report["udpStreamH2"] = true, true, true
				report["established"] = datagrams.received > 0
				report["sent"], report["received"] = datagrams.sent, datagrams.received
			} else {
				report["ok"] = err == nil
				if s != nil {
					report["lastPath"] = "h2"
				}
			}
			json.NewEncoder(os.Stderr).Encode(report)
		}()
	}
	if err != nil {
		conn.Close()
		return
	}
	// Recovery stays inside the same logical session and never reopens a destination.
	err = s.Forward(ctx, conn, dst, udp)
}

func (n *Native) acquire(ctx context.Context) (*session.Session, error) {
	c := n.session
	select {
	case <-c.ctx.Done():
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	case c.gate <- struct{}{}:
	}
	defer func() { <-c.gate }()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if c.active != nil {
		if !c.active.Closing() {
			return c.active, nil
		}
		c.active.Close()
		c.active = nil
	}
	if time.Now().Before(c.retryAt) {
		return nil, c.lastErr
	}
	// Startup and lifetime are different scopes. A successful Check may
	// release its timeout immediately without closing the data connection.
	for i, a := range c.addresses {
		startup, cancel := context.WithTimeout(ctx, 8*time.Second)
		stop := context.AfterFunc(c.ctx, cancel)
		physical, err := n.openSession(startup, a, receipt{})
		stop()
		cancel()
		if err == nil {
			s := session.New(c.ctx, nil)
			c.active = s
			c.addresses[i], c.addresses[0] = c.addresses[0], a
			addresses := append([]netip.AddrPort(nil), c.addresses...)
			c.running.Go(func() { n.maintainSession(s, physical, addresses) })
			return s, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if c.ctx.Err() != nil {
			return nil, net.ErrClosed
		}
		c.lastErr = err
		// Only a failed network dial may try the other IP family. An
		// authenticated rejection or a certificate error ends negotiation.
		var dial *net.OpError
		if !errors.As(err, &dial) || dial.Op != "dial" {
			break
		}
	}
	c.retryAt = time.Now().Add(time.Second)
	return nil, c.lastErr
}

type physicalSession struct {
	link  session.Link
	reply receipt
}

// Replacement connections run strictly after the old reader and writer
// have joined. A quiet profile never maintains an idle backup path.
func (n *Native) maintainSession(s *session.Session, p *physicalSession, addresses []netip.AddrPort) {
	defer s.Close()
	c := n.session
	var failures int
	var last time.Time
	for {
		b := s.Bind(p.reply.received)
		if b == nil {
			p.link.Stop()
			return
		}
		b.Run(c.ctx, p.link)
		if c.ctx.Err() != nil || s.Closing() || !s.HasFlows() {
			return
		}
		if time.Since(last) > recoveryGrace {
			failures = 0
		}
		if failures >= 3 {
			return
		}
		failures++
		last = time.Now()
		req := p.reply
		req.received = s.Received()
		var resumed *physicalSession
		for i := range 3 {
			if i > 0 {
				select {
				case <-c.ctx.Done():
					return
				case <-time.After(time.Duration(i) * 300 * time.Millisecond):
				}
			}
			if !s.HasFlows() || s.Closing() {
				return
			}
			req.generation++
			startup, cancel := context.WithTimeout(c.ctx, 3*time.Second)
			next, err := n.openSession(startup, addresses[i%len(addresses)], req)
			cancel()
			if err == nil {
				resumed = next
				break
			}
			// A failed path can be retried. Authentication, missing state or
			// a policy change can never trigger a new OPEN for an existing flow.
			var network *net.OpError
			if !errors.As(err, &network) && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, io.EOF) {
				return
			}
		}
		if resumed == nil {
			return
		}
		p = resumed
	}
}

func (n *Native) openSession(startup context.Context, a netip.AddrPort, previous receipt) (*physicalSession, error) {
	c := n.session
	opened := time.Now()
	cc, err := c.transport.NewClientConn(startup, "https", a.String())
	if err != nil {
		return nil, err
	}
	reader, writer := io.Pipe()
	ctx, cancel := context.WithCancel(c.ctx)
	shutdown := func() {
		cancel()
		writer.Close()
		reader.Close()
		cc.Close()
	}
	success := false
	defer func() {
		if !success {
			shutdown()
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+a.String()+muxPath, reader)
	if err != nil {
		return nil, err
	}
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(muxHeader, muxVersion)
	previous.set(req.Header)
	if n.config.UDP {
		req.Header.Set("Continuity-UDP", "1")
	}
	if n.extended {
		req.Header.Set("Continuity-Ports", "1")
	}
	stop := context.AfterFunc(startup, cancel)
	res, err := cc.RoundTrip(req)
	stopped := stop()
	if err != nil {
		return nil, err
	}
	if !stopped || startup.Err() != nil || ctx.Err() != nil {
		res.Body.Close()
		if err := startup.Err(); err != nil {
			return nil, err
		}
		return nil, context.Canceled
	}
	reply, ok := parseReceipt(res.Header)
	if !ok || reply.handle == "" ||
		(previous.handle == "" && (reply.generation != 1 || reply.received != 0)) ||
		(previous.handle != "" && (reply.handle != previous.handle || reply.generation != previous.generation)) {
		res.Body.Close()
		return nil, ErrDenied
	}
	if err = n.checkSessionGrant(req, res); err != nil {
		res.Body.Close()
		return nil, err
	}
	success = true
	return &physicalSession{reply: reply, link: session.Link{Handshake: time.Since(opened), Reader: res.Body, Writer: writer, Stop: func() {
		shutdown()
		res.Body.Close()
	}}}, nil
}

func (n *Native) checkSessionGrant(req *http.Request, res *http.Response) error {
	h := res.Header
	if res.StatusCode != http.StatusOK || res.ProtoMajor != 2 || !hybridHandshake(res.TLS) || !res.TLS.HandshakeComplete ||
		res.ContentLength != -1 || !headerIs(h, muxHeader, muxVersion) ||
		!headerIs(h, "Content-Type", "application/octet-stream") || !headerIs(h, "Content-Encoding", "") ||
		!headerIs(h, "Continuity-UDP", req.Header.Get("Continuity-UDP")) ||
		!headerIs(h, "Continuity-Ports", req.Header.Get("Continuity-Ports")) {
		return errors.New("gateway did not accept this Continuity session")
	}
	t, u := h.Get("Continuity-TCP-Ports"), h.Get("Continuity-UDP-Ports")
	if !headerIs(h, "Continuity-TCP-Ports", t) || !headerIs(h, "Continuity-UDP-Ports", u) ||
		n.extended != (t != "" || u != "") || (!n.config.UDP && u != "") {
		return ErrDenied
	}
	g, err := ports.Parse(t, u)
	if err != nil {
		return err
	}
	return n.installGrant(g)
}
