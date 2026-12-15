package link

import (
	"io"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/ports"
)

func TestCheckRetryPacket(t *testing.T) {
	const addr = "127.0.0.1:443"
	var other atomic.Int32
	unexpected := packetTransport(func(*http.Request) (*http.Response, error) {
		other.Add(1)
		return nil, io.ErrClosedPipe
	})
	p := &Pool{paths: [][2]exchange.Path{{{Address: addr, Transport: unexpected}, {Address: addr, Transport: unexpected}}}}
	for _, tc := range []struct {
		name   string
		change func(*http.Response)
	}{
		{"valid", nil},
		{"old gateway", func(r *http.Response) { r.Header.Del(UDPRepairHeader) }},
		{"empty", func(r *http.Response) { r.Header.Set(UDPRepairHeader, "") }},
		{"parity", func(r *http.Response) { r.Header.Set(UDPRepairHeader, "xor6-1") }},
		{"duplicate", func(r *http.Response) { r.Header.Add(UDPRepairHeader, "retry-1") }},
		{"conflicting repair", func(r *http.Response) { r.Header.Add(UDPRepairHeader, "xor6-1") }},
		{"combined", func(r *http.Response) { r.Header.Set(UDPRepairHeader, "retry-1, xor6-1") }},
		{"stream", func(r *http.Response) { r.Header.Set(UDPDeliveryHeader, UDPDeliveryStream) }},
		{"empty delivery", func(r *http.Response) { r.Header.Set(UDPDeliveryHeader, "") }},
		{"HTTP/2", func(r *http.Response) { r.ProtoMajor = 2 }},
		{"denied", func(r *http.Response) { r.StatusCode = http.StatusForbidden }},
		{"missing grant", func(r *http.Response) { r.Header.Del("Continuity-Packet") }},
		{"duplicate grant", func(r *http.Response) { r.Header.Add("Continuity-Packet", "1") }},
		{"missing ports flag", func(r *http.Response) { r.Header.Del("Continuity-Ports") }},
		{"duplicate ports", func(r *http.Response) { r.Header.Add("Continuity-UDP-Ports", "3478") }},
		{"forbidden port", func(r *http.Response) { r.Header.Set("Continuity-UDP-Ports", "52-54") }},
		{"empty policy", func(r *http.Response) {
			r.Header.Del("Continuity-TCP-Ports")
			r.Header.Del("Continuity-UDP-Ports")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h3 := packetTransport(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodHead || req.URL.String() != "https://"+addr+"/packet" ||
					!slices.Equal(req.Header.Values("Continuity-UDP-Repair"), []string{"retry-1"}) ||
					len(req.Header.Values(UDPDeliveryHeader)) != 0 || req.Header.Get("Continuity-UDP") != "1" || req.Header.Get("Continuity-Ports") != "1" {
					t.Error("incorrect selective UDP preflight", req.Header)
				}
				r := &http.Response{ProtoMajor: 3, StatusCode: 204, Header: make(http.Header), Body: http.NoBody}
				r.Header.Set("Continuity-Packet", "1")
				r.Header.Set("Continuity-UDP-Repair", "retry-1")
				r.Header.Set("Continuity-Ports", "1")
				r.Header.Set("Continuity-TCP-Ports", "8443")
				r.Header.Set("Continuity-UDP-Ports", "3478-3480")
				if tc.change != nil {
					tc.change(r)
				}
				return r, nil
			})
			g, path, err := p.CheckRetryPacket(t.Context(), true, h3)
			if tc.change != nil {
				if err == nil || g != (ports.Grant{}) || path != (PacketPath{}) {
					t.Fatalf("unexpected grant %v %v", g, path)
				}
				return
			}
			if err != nil || path != (PacketPath{Address: addr}) || g.TCP.String() != "8443" || g.UDP.String() != "3478-3480" || g.UDP.AllowsUDP(8443) {
				t.Fatal("wrong route or extended grant", path, g, err)
			}
		})
	}
	// Even a valid echo cannot enable unrequested extra ports.
	basic := packetTransport(func(req *http.Request) (*http.Response, error) {
		if len(req.Header.Values("Continuity-Ports")) != 0 || req.Header.Get(UDPRepairHeader) != "retry-1" {
			t.Error("wrong basic preflight")
		}
		h := make(http.Header)
		h.Set("Continuity-Packet", "1")
		h.Set(UDPRepairHeader, "retry-1")
		h.Set("Continuity-Ports", "1")
		h.Set("Continuity-UDP-Ports", "3478")
		return &http.Response{ProtoMajor: 3, StatusCode: 204, Header: h, Body: http.NoBody}, nil
	})
	if g, path, err := p.CheckRetryPacket(t.Context(), false, basic); err != nil || path != (PacketPath{Address: addr}) || g != (ports.Grant{}) {
		t.Fatal("wrong basic grant", g, path, err)
	}
	blocked := packetTransport(func(*http.Request) (*http.Response, error) { return nil, io.ErrClosedPipe })
	if _, _, err := p.CheckRetryPacket(t.Context(), false, blocked); err == nil || other.Load() != 0 {
		t.Fatal("selective grant fell back to a different transport")
	}
}

func TestUnsolicitedRetryGrant(t *testing.T) {
	r := &http.Response{StatusCode: 204, ProtoMajor: 3, Header: make(http.Header)}
	r.Header.Set("Continuity-Packet", "1")
	r.Header.Set(UDPRepairHeader, UDPRepairRetry)
	if parseGrant(r, true, false) != nil || parseGrant(r, false, false) != nil {
		t.Fatal("plain packet check accepted repair")
	}
	for _, h2 := range []bool{false, true} {
		r.Header.Set(UDPDeliveryHeader, UDPDeliveryStream)
		if h2 {
			r.ProtoMajor = 2
			r.Header.Set(UDPDeliveryHeader, UDPDeliveryH2)
		}
		if parseStreamGrant(r, false, h2) != nil {
			t.Fatal("stream grant accepted repair")
		}
	}
}
