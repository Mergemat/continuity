package relay

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Mergemat/continuity/internal/flowwire"
	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
)

const (
	flowPath    = "/flow"
	flowHeader  = "Continuity-Flow"
	flowVersion = "2"
)

type flowPathConn struct {
	checks     int // Active grant checks, under flowClient.gate.
	mux        *muxSession
	ekm        muxEKM
	tlsState   tls.ConnectionState
	h          *http.ClientConn
	upload     *backlog
	addr       string
	cover      *flowwire.Cover
	mu         sync.Mutex
	probe      *flowProbe
	quiet      *time.Timer
	lastReply  time.Time
	grantRTT   atomic.Int64
	setupFloor time.Duration // Shortest of TCP, TLS and initial grant, before publication.
	serving    atomic.Int64
	users      int // Application owners from selection through shutdown, under flowClient.gate.
}

type flowClient struct {
	ctx       context.Context
	cancel    context.CancelFunc
	gate      chan struct{}
	live      *flowPathConn
	draining  *flowPathConn
	addresses []netip.AddrPort
	index     int
	failed    error
	retry     time.Time
}

func newFlowNative(parent context.Context, c NativeConfig, cfg *tls.Config, gatewayPin identity.Pin, index int) (*Native, error) {
	addrs, err := gatewayAddresses(c.Remote, c.AlternateRemote)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	f := &flowClient{ctx: ctx, cancel: cancel, gate: make(chan struct{}, 1), addresses: addrs, index: index}
	return &Native{flow: f, config: c, tls: cfg, gatewayPin: gatewayPin}, nil
}

func (f *flowClient) close() {
	f.cancel()
	f.gate <- struct{}{}
	defer func() { <-f.gate }()
	if f.live != nil {
		f.live.h.Close()
		f.live = nil
	}
	if f.draining != nil {
		f.draining.h.Close()
		f.draining = nil
	}
}

func (n *Native) flowRequest(ctx context.Context, path *flowPathConn, method string) (*http.Request, error) {
	r, err := http.NewRequestWithContext(ctx, method, "https://"+path.addr+flowPath, nil)
	if err != nil {
		return nil, err
	}

	r.Header.Set(flowHeader, flowVersion)
	padHeaders(r.Header, path.cover)
	if n.config.UDP {
		r.Header.Set("Continuity-UDP", "1")
	}
	if n.config.Extended {
		r.Header.Set("Continuity-Ports", "1")
	}
	return r, nil
}

func (n *Native) dialFlow(ctx context.Context, addr netip.AddrPort) (*flowPathConn, error) {
	cfg := n.tls.Clone()
	gatewayIP := addr.Addr().String()
	coverSNI := n.config.CoverSNI
	if coverSNI == "" {
		coverSNI = defaultCoverHost
	}
	hasPin := n.gatewayPin != (identity.Pin{})
	if hasPin {
		cfg.ServerName = coverSNI
		cfg.InsecureSkipVerify = true
		cfg.Rand = newStealthRand(n.gatewayPin)
		pin := n.gatewayPin
		cfg.VerifyConnection = func(st tls.ConnectionState) error {
			if !hybridProtocolTLS13(&st, "h2") || len(st.PeerCertificates) != 1 {
				return ErrDenied
			}
			leaf := st.PeerCertificates[0]
			now := time.Now()
			if identity.Pin(sha256.Sum256(leaf.Raw)) != pin || now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) || leaf.VerifyHostname(gatewayIP) != nil {
				return ErrDenied
			}
			return nil
		}
	} else {
		cfg.ServerName = gatewayIP
		verify := cfg.VerifyConnection
		cfg.VerifyConnection = func(st tls.ConnectionState) error {
			if verify == nil || !hybridProtocol(&st, "h2") {
				return ErrDenied
			}
			return verify(st)
		}
	}
	d := &net.Dialer{Timeout: 6 * time.Second}
	if n.config.Interface != "" {
		if err := link.BindDeviceIndex(d, n.config.Interface, n.flow.index); err != nil {
			return nil, err
		}
	}
	path := &flowPathConn{addr: addr.String(), cover: flowwire.NewCover()}
	// Dual-stack profiles already have a fallback. Recovery and handoff
	// already have a grant and keep their single dial.
	firstConnect := n.grant.Load() == nil && len(n.flow.addresses) == 1
	// Let net/http construct its standard HTTPS protocol offer. Admission
	// still requires the pinned TLS 1.3 peer and negotiated h2, before data.
	started := time.Now()
	var connected time.Time
	dialTCP := func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := dialGateway(ctx, d, network, address, firstConnect)
		if err == nil {
			connected = time.Now()
			tuneTCPSocket(c)
			path.upload = uploadBacklog(c)
		}
		return c, err
	}
	tr := http.Transport{
		ForceAttemptHTTP2:      true,
		TLSClientConfig:        cfg,
		DialContext:            dialTCP,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 8192,
		HTTP2: &http.HTTP2Config{
			MaxReceiveBufferPerConnection: 32 << 20,
			MaxReceiveBufferPerStream:     8 << 20,
			WriteByteTimeout:              15 * time.Second,
		},
	}
	if customTLS := getClientTLSDialer(); customTLS != nil && hasPin {
		tr.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			raw, err := dialTCP(ctx, network, address)
			if err != nil {
				return nil, err
			}
			c, ekm, err := customTLS(ctx, raw, cfg, n.gatewayPin, coverSNI, gatewayIP)
			if err != nil {
				raw.Close()
				return nil, err
			}
			path.ekm = ekm
			return c, nil
		}
	}
	h, err := tr.NewClientConn(ctx, "https", addr.String())
	if err != nil {
		return nil, err
	}
	secured := time.Now()
	path.h = h
	if err := n.checkGrant(ctx, path); err != nil {
		h.Close()
		return nil, err
	}
	path.setupFloor = min(connected.Sub(started), secured.Sub(connected), time.Duration(path.grantRTT.Load()))
	if path.upload != nil {
		path.upload.minWait = time.Duration(path.grantRTT.Load())
	}
	return path, nil
}

func (n *Native) startPath(ctx context.Context, addr netip.AddrPort, check bool) (*flowPathConn, error) {
	return n.dialFlow(ctx, addr)
}

// Health checks always require a fresh round trip on the authenticated session.
func (n *Native) checkGrant(ctx context.Context, path *flowPathConn) error {
	req, err := n.flowRequest(ctx, path, http.MethodHead)
	if err != nil {
		return err
	}
	negotiate := n.config.UDP && path.grantRTT.Load() == 0
	if negotiate {
		req.Header.Set(muxHeader, muxVersion)
	}
	start := time.Now()
	res, err := path.h.RoundTrip(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.ProtoMajor != 2 || res.StatusCode != 204 || !headerIs(res.Header, flowHeader, flowVersion) ||
		!headerIs(res.Header, "Continuity-UDP", req.Header.Get("Continuity-UDP")) ||
		!headerIs(res.Header, "Continuity-Ports", req.Header.Get("Continuity-Ports")) {
		return ErrDenied
	}
	if err := n.installPortHeaders(res.Header); err != nil {
		return err
	}
	path.grantRTT.Store(int64(time.Since(start)))
	if res.TLS != nil {
		path.tlsState = *res.TLS
	}
	if negotiate && res.Header.Get(muxHeader) != "" {
		n.openMux(ctx, path, res)
	}
	path.mu.Lock()
	path.repliedLocked()
	path.mu.Unlock()
	return nil
}

// One current connection per active profile. Only new destinations
// can use a replacement. A failed OPEN may have reached its destination.
func (n *Native) acquireFlow(ctx context.Context, probe bool) (*flowPathConn, error) {
	f := n.flow
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-f.ctx.Done():
		return nil, net.ErrClosed
	case f.gate <- struct{}{}:
	}
	if f.live != nil && f.live.h.Err() == nil && f.ctx.Err() == nil && ctx.Err() == nil {
		if !probe {
			if err := n.recoverStall(ctx); err != nil {
				<-f.gate
				return nil, err
			}
			f.live.users++
		} else {
			f.live.checks++
		}
		path := f.live
		<-f.gate
		if probe {
			defer func() {
				f.gate <- struct{}{}
				path.checks--
				<-f.gate
			}()
			check, cancel := context.WithTimeout(ctx, 6*time.Second)
			defer cancel()
			if err := n.checkGrant(check, path); err != nil {
				return nil, err
			}
		}
		return path, nil
	}
	defer func() { <-f.gate }()
	if f.live != nil && f.live.h.Err() != nil {
		f.live.h.Close()
		f.live = nil
	}
	if f.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if time.Now().Before(f.retry) {
		return nil, f.failed
	}
	for i, a := range f.addresses {
		// Leave room in the supervisor's check deadline for a second
		// address. Never race families or retry a submitted OPEN.
		budget := 6 * time.Second
		if i == 0 && len(f.addresses) > 1 {
			budget = 1500 * time.Millisecond
		}
		startup, cancel := context.WithTimeout(ctx, budget)
		stop := context.AfterFunc(f.ctx, cancel)
		c, err := n.startPath(startup, a, probe)
		stop()
		cancel()
		if err == nil {
			f.live = c
			if !probe {
				c.users++
			}
			// Remember the working family until this profile stops.
			if i > 0 {
				f.addresses[0], f.addresses[i] = a, f.addresses[0]
			}
			return c, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		f.failed = err
		if !pathUnavailable(err) {
			break
		}
	}
	f.retry = time.Now().Add(time.Second)
	return nil, f.failed
}

// Authorization, certificate and protocol failures are never a signal
// to try another endpoint.
func pathUnavailable(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout() ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EAFNOSUPPORT)
}

func (n *Native) forwardFlow(ctx context.Context, c io.ReadWriteCloser, dst netip.AddrPort, udp bool) {
	defer c.Close()
	start := time.Now()
	var established bool
	var usedMux bool
	path, err := n.acquireFlow(ctx, false)
	if err == nil {
		err = n.runFlow(ctx, path, c, dst, udp, &established, &usedMux)
		n.flow.releasePath(path)
	}
	if n.config.Stats {
		lastPath := "h2"
		if usedMux {
			lastPath = "h3"
		}
		stats := map[string]any{"udp": udp, "durationMs": time.Since(start).Milliseconds(), "lastPath": lastPath}
		if udp {
			stats["established"] = established
		} else {
			stats["ok"] = err == nil
		}
		json.NewEncoder(os.Stderr).Encode(stats)
	}
}

func (n *Native) openMux(ctx context.Context, path *flowPathConn, res *http.Response) {
	value, err := base64.RawURLEncoding.DecodeString(res.Header.Get(muxHeader))
	if err != nil || len(value) != 16 || len(res.Header.Values(muxHeader)) != 1 {
		return
	}
	var c *muxCipher
	if path.ekm != nil && res.TLS != nil && res.TLS.HandshakeComplete && hybridProtocolTLS13(res.TLS, "h2") {
		c, err = newMuxCipherWithEKM(path.ekm, [16]byte(value), false)
	} else if res.TLS != nil && res.TLS.HandshakeComplete && hybridProtocolTLS13(res.TLS, "h2") {
		c, err = newMuxCipherWithEKM(res.TLS.ExportKeyingMaterial, [16]byte(value), false)
	} else {
		err = ErrDenied
	}
	if err != nil {
		return
	}
	socket, err := n.dialMuxSocket(ctx, path)
	if err != nil {
		return
	}
	sess := newMuxSession(n.flow.ctx, c, false, nil)
	sess.startClient(socket)
	path.mux = sess
	path.h.SetStateHook(func(h *http.ClientConn) {
		if h.Err() != nil {
			sess.Close()
		}
	})
}

func (n *Native) runFlow(ctx context.Context, path *flowPathConn, c io.ReadWriteCloser, dst netip.AddrPort, udp bool, established, usedMux *bool) error {
	if path.mux != nil {
		path.mux.waitReady(ctx, 250*time.Millisecond)
		if path.mux.isHealthy() {
			st, err := path.mux.OpenStream(dst, udp)
			if err == nil {
				path.serving.Add(1)
				defer path.leaveStream()
				path.activity(n, true)
				*established = true
				*usedMux = true
				return bridgeMuxStream(ctx, st, c, udp)
			}
		}
	}
	open, err := flowwire.Open(dst, udp)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := n.flowRequest(ctx, path, http.MethodPost)
	if err != nil {
		return err
	}
	var b [256]byte
	copy(b[flowwire.Header:], open[:])
	prefix, err := sealFlow(path.cover, b[:], len(open))
	if err != nil {
		return err
	}
	reader, writer := openingPipe(prefix)
	req.Body = reader
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/octet-stream")
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		// Yield before feeding the HTTP/2 body pipe so other streams can write.
		src := path.upload.reader(ctx, trafficReader{c, n, path, false}, udp)
		err := sendFlow(ctx, src, writer, path.cover, udp, nil, ready)
		writer.CloseWithError(err)
		if err != nil {
			cancel()
		}
		done <- err
	}()
	defer func() {
		cancel()
		c.Close()
		reader.Close()
		<-done
	}()
	// A lone stream must never hold back its own upload.
	competing := path.upload.tracksOpens() && path.serving.Load() > 0
	if competing {
		path.upload.beginOpen(time.Duration(path.grantRTT.Load()))
	}
	res, err := n.openStream(path, req, cancel)
	if competing {
		path.upload.endOpen()
	}
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.ProtoMajor != 2 || res.StatusCode != 200 || !headerIs(res.Header, flowHeader, flowVersion) {
		return ErrDenied
	}
	close(ready)
	path.serving.Add(1)
	defer path.leaveStream()
	path.activity(n, true)
	*established = true
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if err := receiveFlow(trafficReader{res.Body, n, path, true}, c, udp, true); err != nil {
		return err
	}
	// A peer FIN leaves the upload open. Continue to observe a stream reset.
	var tail [1]byte
	if n, e := res.Body.Read(tail[:]); n != 0 || e != io.EOF {
		return flowwire.ErrRecord
	}
	return nil
}
