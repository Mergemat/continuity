package link

import (
	"context"
	"errors"
	"net/http"
	"time"

	"continuity.local/continuity/internal/ports"
)

const (
	UDPDeliveryHeader = "Continuity-UDP-Delivery"
	UDPDeliveryStream = "stream-1"
)

// CheckPacket asks the pinned gateway to confirm device permissions. A
// response comes from the same bound pool that will carry application data.
func (p *Pool) CheckPacket(parent context.Context, udp, extended bool, datagrams http.RoundTripper) (ports.Grant, error) {
	return p.checkPacket(parent, udp, extended, false, datagrams)
}

// CheckStreamPacket requires explicit support for ordered UDP delivery on
// an authenticated HTTP/3 path. HTTP/2 cannot carry this association.
func (p *Pool) CheckStreamPacket(parent context.Context, extended bool, datagrams http.RoundTripper) (ports.Grant, error) {
	return p.checkPacket(parent, true, extended, true, datagrams)
}

func (p *Pool) checkPacket(parent context.Context, udp, extended, stream bool, datagrams http.RoundTripper) (ports.Grant, error) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	candidates := 2
	if stream {
		candidates = 1
	}
	count := candidates * len(p.paths)
	answers := make(chan *ports.Grant, count)
	for _, pair := range p.paths {
		for index, path := range pair[:candidates] {
			// The HTTP/3 check can share the native UDP transport. HTTP/2
			// stays independent so a blocked QUIC path cannot delay startup.
			transport := path.Transport
			if udp && index == 0 && datagrams != nil {
				transport = datagrams
			}
			if transport == nil {
				answers <- nil
				continue
			}
			go func() {
				req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+path.Address+"/packet", nil)
				if err != nil {
					answers <- nil
					return
				}
				if udp {
					req.Header.Set("Continuity-UDP", "1")
				}
				if stream {
					req.Header.Set(UDPDeliveryHeader, UDPDeliveryStream)
				}
				if extended {
					req.Header.Set("Continuity-Ports", "1")
				}
				resp, err := transport.RoundTrip(req)
				if err != nil {
					answers <- nil
					return
				}
				resp.Body.Close()
				if stream {
					answers <- parseStreamGrant(resp, extended)
				} else {
					answers <- parseGrant(resp, udp, extended)
				}
			}()
		}
	}
	for range count {
		select {
		case g := <-answers:
			if g != nil {
				return *g, nil
			}
		case <-ctx.Done():
			return ports.Grant{}, ctx.Err()
		}
	}
	return ports.Grant{}, errors.New("no authenticated gateway granted requested packet access")
}

func parseGrant(r *http.Response, udp, extended bool) *ports.Grant {
	if len(r.Header.Values(UDPDeliveryHeader)) != 0 {
		return nil
	}
	return packetPermissions(r, udp, extended)
}

func parseStreamGrant(r *http.Response, extended bool) *ports.Grant {
	v := r.Header.Values(UDPDeliveryHeader)
	if r.ProtoMajor != 3 || len(v) != 1 || v[0] != UDPDeliveryStream {
		return nil
	}
	return packetPermissions(r, true, extended)
}

func packetPermissions(r *http.Response, udp, extended bool) *ports.Grant {
	h := r.Header
	if r.StatusCode != 204 || len(h.Values("Continuity-Packet")) != 1 || h.Get("Continuity-Packet") != "1" {
		return nil
	}
	if !extended {
		return &ports.Grant{}
	}
	if len(h.Values("Continuity-Ports")) != 1 || h.Get("Continuity-Ports") != "1" ||
		len(h.Values("Continuity-TCP-Ports")) > 1 || len(h.Values("Continuity-UDP-Ports")) > 1 {
		return nil
	}
	tcpText, udpText := h.Get("Continuity-TCP-Ports"), h.Get("Continuity-UDP-Ports")
	if (!udp && udpText != "") || (tcpText == "" && udpText == "") {
		return nil
	}
	grant, err := ports.Parse(tcpText, udpText)
	if err != nil {
		return nil
	}
	return &grant
}
