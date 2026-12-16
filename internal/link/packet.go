package link

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/Mergemat/continuity/internal/ports"
)

const (
	UDPRepairHeader   = "Continuity-UDP-Repair"
	UDPRepairRetry    = "retry-1"
	UDPDeliveryHeader = "Continuity-UDP-Delivery"
	UDPDeliveryStream = "stream-1"
	UDPDeliveryH2     = "stream-h2-1"
)

// PacketPath is a hint from the last authenticated grant. A new
// association must still negotiate the selected mode for itself.
type PacketPath struct {
	Address string
	H2      bool
}

// The packet client starts on the same H2 transport as regular exchanges.
// After a stall, give it its own replacement per configured address.
type packetConnections struct {
	mu     sync.Mutex
	fresh  map[string]*http.Transport
	closed bool
}

func (pc *packetConnections) close() {
	pc.mu.Lock()
	pc.closed = true
	old := pc.fresh
	pc.fresh = nil
	pc.mu.Unlock()
	for _, tr := range old {
		tr.CloseIdleConnections()
	}
}

// H2Transport only returns a transport pinned to a configured address.
func (p *Pool) H2Transport(remote string) http.RoundTripper {
	pc := &p.packets
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.closed {
		return nil
	}
	if tr := pc.fresh[remote]; tr != nil {
		return tr
	}
	return p.h2Base(remote)
}

func (p *Pool) h2Base(remote string) http.RoundTripper {
	for _, pair := range p.paths {
		if pair[1].Address == remote {
			return pair[1].Transport
		}
	}
	return nil
}

// RetirePacketH2 isolates a silent connection without interrupting
// active exchanges or sibling associations. Several concurrent probes
// can time out on the same connection. Only the first rotates the pool.
func (p *Pool) RetirePacketH2(remote string, failed *http.Transport) {
	if p == nil || failed == nil {
		return
	}
	original, ok := p.h2Base(remote).(*http.Transport)
	if !ok {
		return
	}
	pc := &p.packets
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.closed {
		return
	}
	cur := pc.fresh[remote]
	if cur == nil {
		cur = original
	}
	if cur != failed {
		return
	}
	tr := original.Clone()
	tr.IdleConnTimeout = 15 * time.Second
	if pc.fresh == nil {
		pc.fresh = make(map[string]*http.Transport)
	}
	pc.fresh[remote] = tr
	if cur != original {
		cur.CloseIdleConnections()
	}
}

// CheckPacket asks the pinned gateway to confirm device permissions.
func (p *Pool) CheckPacket(parent context.Context, udp, extended bool, datagrams http.RoundTripper) (ports.Grant, error) {
	g, _, err := p.checkPacket(parent, udp, extended, "", datagrams, basicCheck)
	return g, err
}

// CheckStreamPacket requires a matching version on its negotiated
// transport. A plain UDP grant cannot silently select ordered records.
func (p *Pool) CheckStreamPacket(parent context.Context, extended bool, datagrams http.RoundTripper) (ports.Grant, PacketPath, error) {
	return p.checkPacket(parent, true, extended, UDPDeliveryStream, datagrams, basicCheck)
}

type checkPurpose uint8

const (
	basicCheck checkPurpose = iota
	managedCheck
	replacementCheck
)

// CheckManagedPacket starts both capability checks immediately. The
// stream transport shares the managed TCP pool and can serve the first
// client connection as soon as it authenticates.
func (p *Pool) CheckManagedPacket(parent context.Context, extended bool, datagrams http.RoundTripper) (ports.Grant, PacketPath, error) {
	return p.checkPacket(parent, true, extended, UDPDeliveryStream, datagrams, managedCheck)
}

// CheckReplacementPacket allows the new route to settle before giving
// up on a failed TCP dial. Use only during managed reauthentication.
func (p *Pool) CheckReplacementPacket(parent context.Context, extended bool, datagrams http.RoundTripper) (ports.Grant, PacketPath, error) {
	return p.checkPacket(parent, true, extended, UDPDeliveryStream, datagrams, replacementCheck)
}

// CheckRetryPacket accepts only an authenticated HTTP/3 grant with
// an exact match for selective datagram recovery.
func (p *Pool) CheckRetryPacket(parent context.Context, extended bool, datagrams http.RoundTripper) (ports.Grant, PacketPath, error) {
	return p.checkPacket(parent, true, extended, UDPRepairRetry, datagrams, basicCheck)
}

func (p *Pool) checkPacket(parent context.Context, udp, extended bool, mode string, datagrams http.RoundTripper, purpose checkPurpose) (ports.Grant, PacketPath, error) {
	managed := purpose != basicCheck
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	type result struct {
		grant    *ports.Grant
		path     PacketPath
		response *http.Response
		index    int
	}
	paths := p.paths
	if purpose == replacementCheck && len(paths) > 1 {
		// The controller explicitly chose this family. A fast reply on
		// the old route cannot confirm reachability of the new one.
		paths = paths[:1]
	}
	count := 2 * len(paths)
	answers := make(chan result, count)
	for address, pair := range paths {
		for i, path := range pair {
			transport := path.Transport
			if udp && i == 0 && datagrams != nil {
				transport = datagrams
			} else if mode == UDPDeliveryStream && i == 1 {
				transport = p.H2Transport(path.Address)
				if purpose == replacementCheck && transport != nil {
					transport = replacementGrant{transport}
				}
			}
			go func() {
				if !managed && mode == UDPDeliveryStream && i == 1 {
					// Standalone checks and UDP recovery initially prefer
					// independent QUIC streams.
					select {
					case <-ctx.Done():
						answers <- result{}
						return
					case <-time.After(150 * time.Millisecond):
					}
				}
				route := PacketPath{path.Address, i == 1}
				grant, response := checkRoute(ctx, transport, route, udp, extended, mode)
				answers <- result{grant, route, response, 2*address + i}
			}()
		}
	}
	for range count {
		select {
		case result := <-answers:
			if result.grant != nil {
				if managed && result.path.H2 {
					p.history.RememberStreamStart(result.index, result.response)
				}
				return *result.grant, result.path, nil
			}
		case <-ctx.Done():
			return ports.Grant{}, PacketPath{}, ctx.Err()
		}
	}
	return ports.Grant{}, PacketPath{}, errors.New("no authenticated gateway granted requested packet access")
}

func checkRoute(ctx context.Context, transport http.RoundTripper, path PacketPath, udp, extended bool, mode string) (*ports.Grant, *http.Response) {
	if transport == nil {
		return nil, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+path.Address+"/packet", nil)
	if err != nil {
		return nil, nil
	}
	if udp {
		req.Header.Set("Continuity-UDP", "1")
	}
	if extended {
		req.Header.Set("Continuity-Ports", "1")
	}
	if mode == UDPRepairRetry {
		if path.H2 {
			return nil, nil
		}
		req.Header.Set(UDPRepairHeader, UDPRepairRetry)
	}
	if mode == UDPDeliveryStream {
		version := UDPDeliveryStream
		if path.H2 {
			version = UDPDeliveryH2
		}
		req.Header.Set(UDPDeliveryHeader, version)
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return nil, nil
	}
	resp.Body.Close()
	if mode == UDPRepairRetry {
		return parseRetryGrant(resp, extended), nil
	}
	if mode == UDPDeliveryStream {
		return parseStreamGrant(resp, extended, path.H2), resp
	}
	return parseGrant(resp, udp, extended), nil
}

func parseGrant(r *http.Response, udp, extended bool) *ports.Grant {
	if len(r.Header.Values(UDPDeliveryHeader)) != 0 || len(r.Header.Values(UDPRepairHeader)) != 0 {
		return nil
	}
	return packetPermissions(r, udp, extended)
}

func parseRetryGrant(r *http.Response, extended bool) *ports.Grant {
	v := r.Header.Values(UDPRepairHeader)
	if r.ProtoMajor != 3 || len(v) != 1 || v[0] != UDPRepairRetry || len(r.Header.Values(UDPDeliveryHeader)) != 0 {
		return nil
	}
	return packetPermissions(r, true, extended)
}

func parseStreamGrant(r *http.Response, extended, h2 bool) *ports.Grant {
	v := r.Header.Values(UDPDeliveryHeader)
	want, version := 3, UDPDeliveryStream
	if h2 {
		want, version = 2, UDPDeliveryH2
	}
	if r.ProtoMajor != want || len(v) != 1 || v[0] != version || len(r.Header.Values(UDPRepairHeader)) != 0 {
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

// CheckAlternateStream asks only the alternate family for its authenticated
// HTTP/3 ordered grant. An early check cannot touch the stalled HTTP/2
// socket or change its preference, dial a target or allocate an association.
func (p *Pool) CheckAlternateStream(ctx context.Context, remote string, datagrams http.RoundTripper) bool {
	if len(p.paths) != 2 || datagrams == nil || ctx.Err() != nil {
		return false
	}
	for i, pair := range p.paths {
		if pair[1].Address == remote {
			path := PacketPath{Address: p.paths[i^1][0].Address}
			grant, _ := checkRoute(ctx, datagrams, path, true, false, UDPDeliveryStream)
			return grant != nil && ctx.Err() == nil
		}
	}
	return false
}
