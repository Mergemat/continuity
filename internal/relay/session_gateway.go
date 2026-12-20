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
	"github.com/Mergemat/continuity/internal/session"
)

const (
	muxPath    = "/session"
	muxHeader  = "Continuity-Session-Version"
	muxVersion = "1"
)

func headerIs(h http.Header, key, value string) bool {
	v := h.Values(key)
	if value == "" {
		return len(v) == 0
	}
	return len(v) == 1 && v[0] == value
}

func (g *Gateway) serveSession(w http.ResponseWriter, r *http.Request, device identity.Pin, p Policy) {
	if r.ProtoMajor != 2 || r.Method != http.MethodPost || r.URL.RequestURI() != muxPath || r.ContentLength != -1 ||
		!headerIs(r.Header, muxHeader, muxVersion) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	udp, extended := len(r.Header.Values("Continuity-UDP")) != 0, len(r.Header.Values("Continuity-Ports")) != 0
	if !hybridHandshake(r.TLS) || !r.TLS.HandshakeComplete || !p.Web || p.Dial == nil || udp && (p.DialUDP == nil || !headerIs(r.Header, "Continuity-UDP", "1")) || extended && !headerIs(r.Header, "Continuity-Ports", "1") {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	req, ok := parseReceipt(r.Header)
	if !ok || req.generation == 1 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !udp {
		p.DialUDP = nil
		p.Extra.UDP = ports.Set{}
	}
	if !extended {
		p.Extra = ports.Grant{}
	} else if p.Extra.TCP.String() == "" && p.Extra.UDP.String() == "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ctl := http.NewResponseController(w)
	if ctl.SetReadDeadline(time.Time{}) != nil || ctl.SetWriteDeadline(time.Now().Add(5*time.Second)) != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	l, handle := g.reserveSession(device, p, udp, extended, req)
	if l == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if req.handle == "" {
		req.generation = 1
	}
	ctx, binding, release := l.bind(r.Context(), req)
	if binding == nil {
		w.WriteHeader(http.StatusConflict)
		return
	}
	defer release()
	h := w.Header()
	receipt{handle, req.generation, l.s.Received()}.set(h)

	h.Set(muxHeader, muxVersion)
	h.Set("Content-Type", "application/octet-stream")
	if udp {
		h.Set("Continuity-UDP", "1")
	}
	if extended {
		h.Set("Continuity-Ports", "1")
	}
	if t := p.Extra.TCP.String(); t != "" {
		h.Set("Continuity-TCP-Ports", t)
	}
	if u := p.Extra.UDP.String(); u != "" {
		h.Set("Continuity-UDP-Ports", u)
	}
	w.WriteHeader(http.StatusOK)
	if ctl.Flush() != nil || ctl.SetWriteDeadline(time.Time{}) != nil {
		binding.Release()
		return
	}
	binding.Run(ctx, session.Link{
		Reader: r.Body, Writer: sessionReply{h2Reply{w, ctl}}, Stop: func() { r.Body.Close() },
	})
}

type sessionReply struct{ h2Reply }

func (w sessionReply) Write(b []byte) (int, error) {
	if err := w.SetWriteDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return 0, err
	}
	n, err := w.h2Reply.Write(b)
	if err == nil {
		err = w.SetWriteDeadline(time.Time{})
	}
	return n, err
}

// No target string is accepted from the network. Apply the narrowed
// device grant here and again inside the destination dialer.
func (g *Gateway) admission(device identity.Pin, p Policy) session.Admit {
	return func(dst netip.AddrPort, udp bool) (func(context.Context) (io.ReadWriteCloser, error), func()) {
		if !dst.IsValid() || dst.Addr().Is4In6() || !public(dst.Addr()) ||
			udp && (p.DialUDP == nil || !p.Extra.UDP.AllowsUDP(dst.Port())) ||
			!udp && (p.Dial == nil || !p.Extra.TCP.AllowsTCP(dst.Port())) {
			return nil, nil
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.ctx.Err() != nil || g.counts[device] >= p.Limit || !g.fits(0, 1, 0) {
			return nil, nil
		}
		g.multiplexed++
		g.counts[device]++
		return func(ctx context.Context) (io.ReadWriteCloser, error) {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				if udp {
					c, err := p.DialUDP(dst)
					if err != nil {
						return nil, err
					}
					return idleDatagram{c}, nil
				}
				c, err := p.Dial(ctx, dst.String())
				if err != nil {
					return nil, err
				}
				if stream, ok := c.(localConn); ok {
					return idleTCP{stream}, nil
				}
				return c, nil
			}, func() {
				g.mu.Lock()
				g.multiplexed--
				g.counts[device]--
				g.mu.Unlock()
			}
	}
}

type idleDatagram struct{ net.Conn }

func (c idleDatagram) Read(b []byte) (int, error) {
	c.SetReadDeadline(time.Now().Add(udpIdle))
	return c.Conn.Read(b)
}
func (c idleDatagram) Write(b []byte) (int, error) {
	c.SetReadDeadline(time.Now().Add(udpIdle))
	c.SetWriteDeadline(time.Now().Add(time.Second))
	return c.Conn.Write(b)
}
