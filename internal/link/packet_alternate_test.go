package link

import (
	"context"
	"net/http"
	"testing"

	"github.com/Mergemat/continuity/exchange"
)

func TestCheckAlternateStream(t *testing.T) {
	const first = "127.0.0.1:443"
	const other = "[::1]:443"
	p := &Pool{paths: [][2]exchange.Path{{{Address: first}, {Address: first}}, {{Address: other}, {Address: other}}}}
	seen := 0
	version := UDPDeliveryStream
	q := packetTransport(func(r *http.Request) (*http.Response, error) {
		seen++
		if r.Method != "HEAD" || r.URL.String() != "https://"+other+"/packet" || r.Header.Get("Continuity-UDP") != "1" || r.Header.Get(UDPDeliveryHeader) != UDPDeliveryStream {
			t.Error("unexpected preflight")
		}
		h := make(http.Header)
		h.Set("Continuity-Packet", "1")
		h.Set(UDPDeliveryHeader, version)
		return &http.Response{StatusCode: 204, ProtoMajor: 3, Body: http.NoBody, Header: h}, nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if p.CheckAlternateStream(ctx, first, q) || p.CheckAlternateStream(t.Context(), "unconfigured", q) || !p.CheckAlternateStream(t.Context(), first, q) || seen != 1 {
		t.Fatal("alternate selection", seen)
	}
	version = UDPDeliveryH2
	if p.CheckAlternateStream(t.Context(), first, q) {
		t.Fatal("accepted mismatched grant")
	}
	p.paths = p.paths[:1]
	if p.CheckAlternateStream(t.Context(), first, q) || seen != 2 {
		t.Fatal("single-address check", seen)
	}
}
