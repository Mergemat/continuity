package relay

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/ports"
	"github.com/quic-go/quic-go/http3"
)

type udpDial func(netip.AddrPort) (*net.UDPConn, error)

func dialPublicUDP(dst netip.AddrPort) (*net.UDPConn, error) {
	return dialAllowedUDP(dst, ports.Set{})
}
func dialAllowedUDP(dst netip.AddrPort, extra ports.Set) (*net.UDPConn, error) {
	if !extra.AllowsUDP(dst.Port()) || dst.Addr().Is4In6() || !public(dst.Addr()) {
		return nil, ErrDenied
	}
	return net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(dst))
}

func (g *Gateway) serveUDP(w http.ResponseWriter, r *http.Request, device identity.Pin, policy Policy) {
	h3, ok := w.(http3.HTTPStreamer)
	if policy.DialUDP == nil || !ok || r.ProtoMajor != 3 || r.Proto != udpProtocol || r.URL.RequestURI() != udpPath {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ordered, valid := requestedDelivery(r.Header)
	repair := r.Header.Values(repairHeader)
	if !valid || len(repair) > 1 || len(repair) == 1 && repair[0] != repairVersion && repair[0] != retryVersion {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	a := &udpAttachment{stop: cancel, retryWorker: len(repair) == 1 && repair[0] == retryVersion}
	u, id, status := g.bindUDP(device, policy, r.Header, a)
	if status != http.StatusOK {
		w.WriteHeader(status)
		return
	}
	keep := id != ""
	defer func() { u.detach(a, keep) }()
	if keep {
		w.Header().Set(sessionHeader, id)
	}
	if len(repair) == 1 {
		if repair[0] == retryVersion {
			a.sender.retry = newRetryPeer()
		} else {
			a.sender.repair = new(repairEncoder)
		}
		w.Header().Set(repairHeader, repair[0])
	}
	if ordered {
		w.Header().Set(deliveryHeader, deliveryVersion)
	}
	s := h3.HTTPStream()
	defer s.Close()
	w.WriteHeader(http.StatusOK)
	if http.NewResponseController(w).Flush() != nil {
		s.CancelRead(0)
		return
	}
	a.sender.stream = s
	if ordered {
		a.sender.records = &recordWriter{stream: s}
		a.ready.Store(true)
		keep = u.readRecords(ctx, s, a, policy.Extra.UDP, keep, func() { s.CancelRead(0) })
		return
	}
	a.ready.Store(true)
	closed := make(chan bool, 1)
	go func() {
		closed <- readControl(s, id != "")
		cancel()
	}()
	var receive assembler
	if r := a.sender.retry; r != nil {
		receive.retry = r
		done := make(chan struct{})
		go func() { defer close(done); r.run(ctx, &a.sender) }()
		defer func() { a.ready.Store(false); cancel(); <-done }()
	}
	receive.receivePackets(ctx, s, policy.Extra.UDP, func(dst netip.AddrPort, _, payload []byte) {
		u.forward(a, dst, payload)
	})
	s.CancelRead(0)
	if <-closed {
		keep = false
	}
}

// A zero explicitly releases a resumable session. Only a one-byte
// reachability check is echoed. Neither control resets the idle timer.
func readControl(s *http3.Stream, resumable bool) bool {
	var b [1]byte
	for {
		if _, err := io.ReadFull(s, b[:]); err != nil {
			return false
		}
		if !resumable || b[0] != 1 {
			return true
		}
		s.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := s.Write(b[:]); err != nil {
			return false
		}
		s.SetWriteDeadline(time.Time{})
	}
}

// Only advertise the HTTP/3 setting if at least one device opted in.
// Each request still requires the corresponding device permission.
func (g *Gateway) SupportsDatagrams() bool {
	for _, p := range g.policies {
		if p.DialUDP != nil {
			return true
		}
	}
	return false
}
