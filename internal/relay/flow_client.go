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
	h        *http.ClientConn
	addr     string
	cover    *flowwire.Cover
	mu       sync.Mutex
	probe    *flowProbe
	grantRTT atomic.Int64
	serving  atomic.Int64
}

type flowProbe struct {
	accelerated bool
	cancel      context.CancelFunc
	pending     map[*http.Request]struct{}
}

type flowClient struct {
	ctx       context.Context
	cancel    context.CancelFunc
	gate      chan struct{}
	live      *flowPathConn
	addresses []netip.AddrPort
	index     int
	failed    error
	retry     time.Time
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
	// Let net/http construct its standard HTTPS protocol offer. Admission
	// still requires the pinned TLS 1.3 peer and negotiated h2, before data.
	tr := http.Transport{
		ForceAttemptHTTP2:      true,
		TLSClientConfig:        cfg,
		DialContext:            d.DialContext,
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
	path := &flowPathConn{h: h, addr: addr.String(), cover: flowwire.NewCover()}
	if err := n.checkGrant(ctx, path); err != nil {
		h.Close()
		return nil, err
	}
	return path, nil
}

// Health checks always require a fresh round trip on the authenticated session.
func (n *Native) checkGrant(ctx context.Context, path *flowPathConn) error {
	req, err := n.flowRequest(ctx, path, http.MethodHead)
	if err != nil {
		return err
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
	return nil
}

// Only shorten the silent-path window when no established stream would
// be disrupted. Use a gateway round trip, never a destination response.
func (path *flowPathConn) probeWindow() (delay, timeout time.Duration) {
	rtt := time.Duration(path.grantRTT.Load())
	if rtt <= 0 || rtt >= 750*time.Millisecond || path.serving.Load() != 0 {
		return 3 * time.Second, 5 * time.Second
	}
	return max(time.Second, 4*rtt), min(5*time.Second, max(3*time.Second, 8*rtt))
}

// The session owns the check. A tab closing must not stop recovery for
// other slow OPENs. A fast response only has to stop its own timer.
func (n *Native) openStream(path *flowPathConn, req *http.Request) (*http.Response, error) {
	var finished bool // guarded by path.mu once the timer fires
	delay, timeout := path.probeWindow()
	watchdog := time.AfterFunc(delay, func() {
		path.mu.Lock()
		if finished || req.Context().Err() != nil {
			path.mu.Unlock()
			return
		}
		if path.probe != nil {
			path.probe.pending[req] = struct{}{}
			path.mu.Unlock()
			return
		}
		ctx, cancel := context.WithTimeout(n.flow.ctx, timeout)
		probe := &flowProbe{
			accelerated: delay+timeout < 8*time.Second,
			cancel:      cancel,
			pending:     map[*http.Request]struct{}{req: {}},
		}
		path.probe = probe
		path.mu.Unlock()
		defer cancel()
		err := n.checkGrant(ctx, path)
		if path.finishProbe(probe, err != nil && ctx.Err() == context.DeadlineExceeded) {
			path.h.Close()
		}
	})
	res, err := path.h.RoundTrip(req)
	if !watchdog.Stop() {
		path.mu.Lock()
		finished = true
		if probe := path.probe; probe != nil {
			delete(probe.pending, req)
			if len(probe.pending) == 0 {
				path.probe = nil
				probe.cancel()
			}
		}
		path.mu.Unlock()
	}
	return res, err
}

// A cancelled check can finish after a new one has started. Only the
// current check may retire this socket, and only for a still-pending OPEN.
func (path *flowPathConn) finishProbe(probe *flowProbe, timeout bool) bool {
	path.mu.Lock()
	defer path.mu.Unlock()
	if path.probe != probe {
		return false
	}
	path.probe = nil
	// A different OPEN may have established a working stream while
	// this faster check was outstanding. Preserve that stream.
	if timeout && (!probe.accelerated || path.serving.Load() == 0) {
		for req := range probe.pending {
			if req.Context().Err() == nil {
				return true
			}
		}
	}
	return false
}

// One authenticated connection per active profile. Only new destinations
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
		path := f.live
		<-f.gate
		if probe {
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
		// address. Never start two connections or retry a submitted OPEN.
		budget := 6 * time.Second
		if i == 0 && len(f.addresses) > 1 {
			budget = 1500 * time.Millisecond
		}
		startup, cancel := context.WithTimeout(ctx, budget)
		stop := context.AfterFunc(f.ctx, cancel)
		c, err := n.dialFlow(startup, a)
		stop()
		cancel()
		if err == nil {
			f.live = c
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
		err = n.runFlow(ctx, path, c, dst, udp, &established)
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
	timer := time.AfterFunc(12*time.Second, cancel)
	defer timer.Stop()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		err := sendFlow(ctx, c, writer, path.cover, udp, nil, ready)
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
	res, err := n.openStream(path, req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if !timer.Stop() || res.ProtoMajor != 2 || res.StatusCode != 200 || !headerIs(res.Header, flowHeader, flowVersion) {
		return ErrDenied
	}
	path.serving.Add(1)
	defer path.serving.Add(-1)
	*established = true
	close(ready)
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if err := receiveFlow(res.Body, c, udp, true); err != nil {
		return err
	}
	// A peer FIN leaves the upload open. Continue to observe a stream reset.
	var tail [1]byte
	if n, e := res.Body.Read(tail[:]); n != 0 || e != io.EOF {
		return flowwire.ErrRecord
	}
	return nil
}
