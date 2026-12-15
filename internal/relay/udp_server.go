package relay

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sync"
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
	g.mu.Lock()
	if g.ctx.Err() != nil || g.counts[device] >= policy.Limit || len(g.active)+g.udpActive >= 128 {
		g.mu.Unlock()
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	g.counts[device]++
	g.udpActive++
	g.workers.Add(1)
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.counts[device]--
		g.udpActive--
		g.mu.Unlock()
		g.workers.Done()
	}()

	s := h3.HTTPStream()
	defer s.Close()
	w.WriteHeader(http.StatusOK)
	if http.NewResponseController(w).Flush() != nil {
		s.CancelRead(0)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(g.ctx, cancel)
	defer stop()
	idle := time.AfterFunc(udpIdle, cancel)
	defer idle.Stop()
	var workers sync.WaitGroup
	workers.Go(func() {
		var b [1]byte
		s.Read(b[:]) // FIN or unexpected control data ends the association.
		cancel()
	})
	sender := packetSender{stream: s}
	var mu sync.Mutex
	peers := make(map[netip.AddrPort]*net.UDPConn)
	receivePackets(ctx, s, func(dst netip.AddrPort, _, payload []byte) {
		idle.Reset(udpIdle)
		mu.Lock()
		c := peers[dst]
		if c == nil && len(peers) < 8 {
			var err error
			c, err = policy.DialUDP(dst)
			if err != nil {
				mu.Unlock()
				return
			}
			peers[dst] = c
			c.SetReadDeadline(time.Now().Add(30 * time.Second))
			workers.Go(func() {
				defer func() {
					c.Close()
					mu.Lock()
					delete(peers, dst)
					mu.Unlock()
				}()
				if err := sendReplies(ctx, c, dst, &sender); err != nil {
					cancel()
				}
			})
		}
		mu.Unlock()
		if c == nil {
			return
		}
		c.SetReadDeadline(time.Now().Add(30 * time.Second))
		c.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := c.Write(payload); err != nil {
			c.Close()
		}
	})
	cancel()
	s.CancelRead(0)
	mu.Lock()
	for _, c := range peers {
		c.Close()
	}
	mu.Unlock()
	workers.Wait()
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

// Socket errors retire one destination. Transport errors end the association.
func sendReplies(ctx context.Context, c *net.UDPConn, dst netip.AddrPort, sender *packetSender) error {
	var b [maxPacket + 1]byte
	header := udpHeader(b[:0], dst)
	for ctx.Err() == nil {
		n, err := c.Read(b[len(header):])
		if err != nil {
			return nil
		}
		if n == 0 || n > maxPayload {
			continue
		}
		if err := sender.send(b[:len(header)+n]); err != nil {
			return err
		}
	}
	return nil
}
