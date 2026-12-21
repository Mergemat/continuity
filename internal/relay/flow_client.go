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
	"syscall"
	"time"

	"github.com/Mergemat/continuity/internal/flowwire"
	"github.com/Mergemat/continuity/internal/link"
)

const (
	flowPath    = "/flow"
	flowHeader  = "Continuity-Flow"
	flowVersion = "2"
)

type flowPathConn struct {
	delivery   func() deliverySample
	checks     int // Active grant checks, under flowClient.gate.
	downloads  *downloadClient
	h          *http.ClientConn
	upload     *backlog
	addr       string
	cover      *flowwire.Cover
	mu         sync.Mutex
	probe      *flowProbe
	quiet      *time.Timer
	lastReply  time.Time
	slowAt     time.Time
	activeSlow atomic.Pointer[downloadReceiver]
	grantRTT   atomic.Int64
	setupFloor time.Duration // Shortest of TCP, TLS and initial grant, before publication.
	serving    atomic.Int64
	users      int // Application owners from selection through shutdown, under flowClient.gate.
}

type flowClient struct {
	ctx          context.Context
	cancel       context.CancelFunc
	gate         chan struct{}
	live         *flowPathConn
	draining     *flowPathConn
	addresses    []netip.AddrPort
	index        int
	failed       error
	retry        time.Time
	refreshAfter time.Time
}

func newFlowNative(parent context.Context, c NativeConfig, cfg *tls.Config, index int) (*Native, error) {
	addrs, err := gatewayAddresses(c.Remote, c.AlternateRemote)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	f := &flowClient{ctx: ctx, cancel: cancel, gate: make(chan struct{}, 1), addresses: addrs, index: index}
	return &Native{flow: f, config: c, tls: cfg}, nil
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
	cfg.ServerName = addr.Addr().String()
	verify := cfg.VerifyConnection
	cfg.VerifyConnection = func(st tls.ConnectionState) error {
		if verify == nil || !hybridProtocol(&st, "h2") {
			return ErrDenied
		}
		return verify(st)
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
	tr := http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   cfg,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			c, err := dialGateway(ctx, d, network, address, firstConnect)
			if err == nil {
				connected = time.Now()
				path.upload = uploadBacklog(c)
				path.delivery = observeDelivery(c)
			}
			return c, err
		},
		DisableCompression:     true,
		MaxResponseHeaderBytes: 8192,
		HTTP2: &http.HTTP2Config{
			MaxReceiveBufferPerConnection: 8 << 20,
			MaxReceiveBufferPerStream:     2 << 20,
			WriteByteTimeout:              15 * time.Second,
		},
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

// A cold dial requires three round trips. A slow but consistent
// long-distance route does not justify spending another handshake.
func startupBudget(elapsed, floor time.Duration) time.Duration {
	if floor <= 0 || elapsed <= max(secondConnectDelay, 6*floor) {
		return 0
	}
	return min(time.Second, elapsed*2/3)
}

// The gate is held and no destination has been submitted. Only the
// first check on a single-address profile may compare two grants.
// Keep the first authorized session on a network timeout. A changed
// grant or rejected certificate must still fail the check.
func (n *Native) startPath(ctx context.Context, addr netip.AddrPort, check bool) (*flowPathConn, error) {
	compare := check && len(n.flow.addresses) == 1 && n.grant.Load() == nil
	started := time.Now()
	first, err := n.dialFlow(ctx, addr)
	if err != nil || !compare {
		return first, err
	}
	budget := startupBudget(time.Since(started), first.setupFloor)
	if budget == 0 {
		return first, nil
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= budget {
		return first, nil
	}
	trial, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	second, err := n.dialFlow(trial, addr)
	if ctx.Err() != nil {
		if second != nil {
			second.h.Close()
		}
		first.h.Close()
		return nil, ctx.Err()
	}
	if pathUnavailable(err) && first.h.Err() == nil {
		return first, nil
	}
	first.h.Close()
	return second, err
}

// Health checks always require a fresh round trip on the authenticated session.
func (n *Native) checkGrant(ctx context.Context, path *flowPathConn) error {
	req, err := n.flowRequest(ctx, path, http.MethodHead)
	if err != nil {
		return err
	}
	negotiate := n.config.UDP && path.grantRTT.Load() == 0
	if negotiate {
		req.Header.Set(sessionHeader, "1")
		req.Header.Set(modeHeader, stripedMode)
		req.Header.Set(historyHeader, historySize)
		req.Header.Set(receiptHeader, dataReceipt)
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
	if negotiate && res.Header.Get(sessionHeader) != "" {
		n.openDownloads(ctx, path, res)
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
	path, err := n.acquireFlow(ctx, false)
	if err == nil {
		var before deliverySample
		if !udp && path.delivery != nil {
			before = path.delivery()
		}
		began := time.Now()
		err = n.runFlow(ctx, path, c, dst, udp, &established)
		if established && !udp {
			path.noteDelivery(before, time.Since(began))
		}
		n.flow.releasePath(path)
	}
	if n.config.Stats {
		stats := map[string]any{"udp": udp, "durationMs": time.Since(start).Milliseconds(), "lastPath": "h2"}
		if udp {
			stats["established"] = established
		} else {
			stats["ok"] = err == nil
		}
		json.NewEncoder(os.Stderr).Encode(stats)
	}
}

func (n *Native) runFlow(ctx context.Context, path *flowPathConn, c io.ReadWriteCloser, dst netip.AddrPort, udp bool, established *bool) error {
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
	var inbox *downloadInbox
	var packets *datagramReader
	var source io.Reader = c
	if udp {
		req.Header.Set(datagramHeader, "1")
		packets = &datagramReader{ReadWriteCloser: c, client: true}
		source = packets
	} else if n.config.UDP {
		inbox = path.downloads.reserve(req, path)
		if inbox != nil {
			defer inbox.retire()
			defer path.downloads.streams.Delete(inbox.pipe.id)
		}
	}
	var ordered *downloadReceiver
	var receiveErr error
	var ready chan struct{}
	if inbox != nil {
		ready = inbox.ready
		var stopPackets func()
		ordered, stopPackets = inbox.start(ctx, c)
		defer func() {
			stopPackets()
			if receiveErr != nil && ordered.slowFailure() {
				path.mu.Lock()
				path.slowAt = time.Now()
				path.mu.Unlock()
			}
		}()
	} else {
		ready = make(chan struct{})
	}
	done := make(chan error, 1)
	go func() {
		// Yield before feeding the HTTP/2 body pipe so other streams can write.
		src := path.upload.reader(ctx, trafficReader{source, n, path, false}, udp)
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
	hasStream := len(res.Header.Values(streamHeader)) != 0
	if hasStream && (inbox == nil || !headerIs(res.Header, streamHeader, req.Header.Get(streamHeader))) {
		return ErrDenied
	}
	if inbox != nil {
		if !inbox.decide(hasStream) {
			return ErrDenied
		}
	} else {
		close(ready)
	}
	if !hasStream {
		path.serving.Add(1)
		defer path.leaveStream()
	}
	path.activity(n, true)
	*established = true
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	var sink io.Writer = c
	if packets != nil && res.Header.Get(datagramHeader) != "" {
		stopPackets := n.startDatagrams(ctx, path, res, packets, c)
		defer stopPackets()
	} else if hasStream {
		sink = ordered
	} else if inbox != nil && inbox.history {
		// The current stream stays on TLS. A new challenge can restore
		// the datagram grant for later requests without replaying this one.
		path.downloads.probe(true)
	}
	if receiveErr = receiveFlow(trafficReader{res.Body, n, path, true}, sink, udp, true); receiveErr != nil {
		return receiveErr
	}
	// A peer FIN leaves the upload open. Continue to observe a stream reset.
	var tail [1]byte
	if n, e := res.Body.Read(tail[:]); n != 0 || e != io.EOF {
		return flowwire.ErrRecord
	}
	return nil
}
