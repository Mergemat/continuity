package relay

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"continuity.local/continuity/internal/identity"
	"github.com/quic-go/quic-go/http3"
)

type udpDial func(netip.AddrPort) (*net.UDPConn, error)

func dialPublicUDP(dst netip.AddrPort) (*net.UDPConn, error) {
	if dst.Port() != 443 || !public(dst.Addr()) {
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
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	a := &udpAttachment{stop: cancel}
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
	s := h3.HTTPStream()
	defer s.Close()
	w.WriteHeader(http.StatusOK)
	if http.NewResponseController(w).Flush() != nil {
		s.CancelRead(0)
		return
	}
	a.sender.stream = s
	a.ready.Store(true)
	closed := make(chan bool, 1)
	go func() {
		closed <- readControl(s, id != "")
		cancel()
	}()
	receivePackets(ctx, s, func(dst netip.AddrPort, _, payload []byte) {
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
