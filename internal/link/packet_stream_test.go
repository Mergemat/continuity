package link

import (
	"io"
	"net/http"
	"sync/atomic"
	"testing"

	"continuity.local/continuity/exchange"
)

type packetTransport func(*http.Request) (*http.Response, error)

func (f packetTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCheckStreamPacket(t *testing.T) {
	var h2Calls atomic.Int32
	h2 := packetTransport(func(r *http.Request) (*http.Response, error) {
		h2Calls.Add(1)
		h := make(http.Header)
		h.Set("Continuity-Packet", "1")
		return &http.Response{ProtoMajor: 2, StatusCode: 204, Header: h, Body: http.NoBody}, nil
	})
	p := &Pool{paths: [][2]exchange.Path{{
		{Address: "127.0.0.1:443"},
		{Address: "127.0.0.1:444", Transport: h2},
	}}}
	for _, tc := range []struct {
		name    string
		proto   int
		echo    []string
		success bool
	}{
		{"valid", 3, []string{"stream-1"}, true},
		{"old gateway", 3, nil, false},
		{"wrong delivery", 3, []string{"stream-2"}, false},
		{"duplicate", 3, []string{"stream-1", "stream-1"}, false},
		{"wrong transport", 2, []string{"stream-1"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h3 := packetTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodHead || r.URL.String() != "https://127.0.0.1:443/packet" ||
					r.Header.Get("Continuity-UDP") != "1" || r.Header.Get("Continuity-Ports") != "1" ||
					r.Header.Get("Continuity-UDP-Delivery") != "stream-1" {
					t.Error("incorrect preflight")
				}
				h := make(http.Header)
				h.Set("Continuity-Packet", "1")
				h.Set("Continuity-Ports", "1")
				h.Set("Continuity-UDP-Ports", "3478")
				for _, v := range tc.echo {
					h.Add(UDPDeliveryHeader, v)
				}
				return &http.Response{ProtoMajor: tc.proto, StatusCode: 204, Header: h, Body: http.NoBody}, nil
			})
			g, err := p.CheckStreamPacket(t.Context(), true, h3)
			if (err == nil) != tc.success || g.UDP.Has(3478) != tc.success {
				t.Fatalf("wrong grant, err %v", err)
			}
		})
	}
	blocked := packetTransport(func(*http.Request) (*http.Response, error) { return nil, io.ErrClosedPipe })
	if _, err := p.CheckStreamPacket(t.Context(), false, blocked); err == nil || h2Calls.Load() != 0 {
		t.Fatal("stream probe attempted HTTP/2 fallback")
	}
	if _, err := p.CheckPacket(t.Context(), true, false, blocked); err != nil || h2Calls.Load() != 1 {
		t.Fatal("ordinary probe lost HTTP/2 fallback", err)
	}
}

func TestPacketRejectsUnsolicitedDelivery(t *testing.T) {
	r := &http.Response{StatusCode: 204, ProtoMajor: 3, Header: make(http.Header)}
	r.Header.Set("Continuity-Packet", "1")
	for _, v := range []string{"", UDPDeliveryStream, "unknown"} {
		r.Header.Set(UDPDeliveryHeader, v)
		if parseGrant(r, true, false) != nil || parseGrant(r, false, false) != nil {
			t.Fatal("accepted unsolicited delivery")
		}
	}
}
