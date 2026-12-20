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
	"syscall"
	"time"

	"github.com/Mergemat/continuity/internal/flowwire"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	flowPath     = "/flow"
	flowProtocol = "continuity-flow"
	flowHeader   = "Continuity-Flow"
	flowVersion  = "1"
)

type flowPathConn struct {
	q     *quic.Conn
	h     *http3.ClientConn
	addr  string
	cover *flowwire.Cover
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
		f.live.q.CloseWithError(0, "")
		f.live = nil
	}
}

func (n *Native) flowRequest(ctx context.Context, addr, method string) (*http.Request, error) {
	r, err := http.NewRequestWithContext(ctx, method, "https://"+addr+flowPath, nil)
	if err != nil {
		return nil, err
	}
	if method == http.MethodConnect {
		r.Proto = flowProtocol
	}
	r.Header.Set(flowHeader, flowVersion)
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
	cfg.NextProtos = []string{http3.NextProtoH3}
	verify := cfg.VerifyConnection
	cfg.VerifyConnection = func(st tls.ConnectionState) error {
		if verify == nil || !hybridProtocol(&st, http3.NextProtoH3) {
			return ErrDenied
		}
		return verify(st)
	}
	q, err := dialUDPLink(ctx, addr, cfg, n.config.Interface, n.flow.index)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			q.CloseWithError(0, "")
		}
	}()
	tr := http3.Transport{EnableDatagrams: true, DisableCompression: true, MaxResponseHeaderBytes: 8192}
	h := tr.NewClientConn(q)
	path := &flowPathConn{q, h, addr.String(), flowwire.NewCover()}
	if err := n.checkGrant(ctx, path); err != nil {
		return nil, err
	}
	ok = true
	return path, nil
}

// checkGrant always makes an authenticated round trip. A live local QUIC
// context can outlast an unplugged interface by a full idle timeout.
func (n *Native) checkGrant(ctx context.Context, path *flowPathConn) error {
	// The grant travels in parallel with the server's HTTP/3 settings.
	req, err := n.flowRequest(ctx, path.addr, http.MethodHead)
	if err != nil {
		return err
	}
	res, err := path.h.RoundTrip(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.ProtoMajor != 3 || res.StatusCode != 204 || !headerIs(res.Header, flowHeader, flowVersion) ||
		!headerIs(res.Header, "Continuity-UDP", req.Header.Get("Continuity-UDP")) ||
		!headerIs(res.Header, "Continuity-Ports", req.Header.Get("Continuity-Ports")) {
		return ErrDenied
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-path.h.Context().Done():
		return net.ErrClosed
	case <-path.h.ReceivedSettings():
		if !path.h.Settings().EnableExtendedConnect || n.config.UDP && !path.h.Settings().EnableDatagrams {
			return ErrDenied
		}
	}
	return n.installPortHeaders(res.Header)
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
	if f.live != nil && f.live.q.Context().Err() == nil && f.ctx.Err() == nil && ctx.Err() == nil {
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
		errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) ||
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
		stats := map[string]any{"udp": udp, "durationMs": time.Since(start).Milliseconds(), "lastPath": "h3"}
		if udp {
			stats["established"] = established
		} else {
			stats["ok"] = err == nil
		}
		if d, ok := c.(idleDatagram); ok {
			if q, ok := d.Conn.(interface {
				UDPIngress() (uint64, uint64, uint64)
				MaxUDPQueueWait() time.Duration
			}); ok {
				_, overflow, closed := q.UDPIngress()
				stats["udpIngressDropped"] = overflow + closed
				stats["maxUDPQueueWaitMs"] = q.MaxUDPQueueWait().Milliseconds()
			}
		}
		json.NewEncoder(os.Stderr).Encode(stats)
	}
}

func (n *Native) runFlow(ctx context.Context, path *flowPathConn, c io.ReadWriteCloser, dst netip.AddrPort, udp bool, established *bool) error {
	open, err := flowwire.Open(dst, udp)
	if err != nil {
		return err
	}
	req, err := n.flowRequest(ctx, path.addr, http.MethodConnect)
	if err != nil {
		return err
	}
	startup, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	s, err := path.h.OpenRequestStream(startup)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(startup, func() { resetFlow(s) })
	defer stop()
	if err = s.SendRequestHeader(req); err != nil {
		resetFlow(s)
		return err
	}
	var buf [256]byte
	copy(buf[flowwire.Header:], open[:])
	if err = writeFlow(s, path.cover, buf[:], len(open), false); err != nil {
		resetFlow(s)
		return err
	}
	// Upload the initial bytes immediately. Destination permission was
	// checked on the pinned connection. No application bytes are retried.
	return pumpFlow(ctx, path.q.Context(), s, c, udp, path.cover, func() error {
		res, e := s.ReadResponse()
		if e != nil {
			return e
		}
		if !stop() || res.StatusCode != 200 || !headerIs(res.Header, flowHeader, flowVersion) {
			return ErrDenied
		}
		*established = true
		return nil
	})
}
