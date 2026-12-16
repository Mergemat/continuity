package link

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mergemat/continuity/exchange"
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
			g, _, err := p.CheckStreamPacket(t.Context(), true, h3)
			if (err == nil) != tc.success || g.UDP.Has(3478) != tc.success {
				t.Fatalf("wrong grant, err %v", err)
			}
		})
	}
	blocked := packetTransport(func(*http.Request) (*http.Response, error) { return nil, io.ErrClosedPipe })
	if _, _, err := p.CheckStreamPacket(t.Context(), false, blocked); err == nil {
		t.Fatal("ordinary HTTP/2 grant accepted as ordered delivery")
	}
	before := h2Calls.Load()
	if _, err := p.CheckPacket(t.Context(), true, false, blocked); err != nil || h2Calls.Load() <= before {
		t.Fatal("ordinary probe lost HTTP/2 fallback", err)
	}
	p.paths[0][1].Transport = packetTransport(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get(UDPDeliveryHeader) != UDPDeliveryH2 {
			t.Error("incorrect stream transport")
		}
		h := http.Header{}
		h.Set("Continuity-Packet", "1")
		h.Set(UDPDeliveryHeader, UDPDeliveryH2)
		return &http.Response{ProtoMajor: 2, StatusCode: 204, Header: h, Body: http.NoBody}, nil
	})
	_, path, err := p.CheckStreamPacket(t.Context(), false, blocked)
	if err != nil || !path.H2 || path.Address != "127.0.0.1:444" || p.H2Transport(path.Address) == nil || p.H2Transport("127.0.0.1:443") != nil {
		t.Fatal("missing pinned fallback", err)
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

func TestRecordCarrierRotation(t *testing.T) {
	const remote = "127.0.0.1:444"
	base := &http.Transport{TLSClientConfig: &tls.Config{ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13}, Protocols: http2Only()}
	p := &Pool{paths: [][2]exchange.Path{{{Address: remote}, {Address: remote, Transport: base}}}}
	stale := base
	for round := range 3 {
		var wg sync.WaitGroup
		var seen [16]http.RoundTripper
		for i := range seen {
			wg.Go(func() {
				p.RetirePacketH2(remote, stale)
				seen[i] = p.H2Transport(remote)
			})
		}
		wg.Wait()
		next, ok := seen[0].(*http.Transport)
		if !ok || next == base || next == stale || next.TLSClientConfig == base.TLSClientConfig || next.TLSClientConfig.MinVersion != tls.VersionTLS13 || next.TLSClientConfig.ServerName != "127.0.0.1" || next.IdleConnTimeout != 15*time.Second || !next.Protocols.HTTP2() || next.Protocols.HTTP1() {
			t.Fatalf("round %d: lost pin or wrong protocol", round)
		}
		for _, got := range seen {
			if got != next {
				t.Fatal("concurrent stalls rotated twice")
			}
		}
		if p.paths[0][1].Transport != base {
			t.Fatal("interfered with normal HTTP/2 exchanges")
		}
		p.RetirePacketH2("127.0.0.1:445", stale)
		if p.H2Transport("127.0.0.1:445") != nil {
			t.Fatal("unconfigured address accepted")
		}
		stale = next
	}
	p.Close()
	p.RetirePacketH2(remote, stale)
	if p.H2Transport(remote) != nil {
		t.Fatal("reopened a closed pool")
	}
}

func TestManagedOpeningRequiresAuthenticatedH2Grant(t *testing.T) {
	for _, mode := range []string{"valid", "wrong protocol", "old gateway", "repeated", "conflicting", "wrong flow", "missing TLS", "legacy TLS", "unverified", "denied", "invalid grant", "standalone"} {
		t.Run(mode, func(t *testing.T) {
			blocked := packetTransport(func(*http.Request) (*http.Response, error) { return nil, io.ErrClosedPipe })
			tr := packetTransport(func(r *http.Request) (*http.Response, error) {
				h := http.Header{}
				exchange.AdvertiseStart(h)
				h.Set(UDPDeliveryHeader, UDPDeliveryH2)
				h.Set("Continuity-Packet", "1")
				state := &tls.ConnectionState{Version: tls.VersionTLS13, VerifiedChains: [][]*x509.Certificate{{{}}}}
				res := &http.Response{ProtoMajor: 2, TLS: state, Header: h, StatusCode: 204, Body: http.NoBody}
				switch mode {
				case "wrong protocol":
					res.ProtoMajor = 3
				case "old gateway":
					h.Del("Exchange-Start")
				case "repeated":
					h.Add("Exchange-Start", "prefix-1")
				case "conflicting":
					h.Add("Exchange-Download", "other")
				case "wrong flow":
					h.Set("Exchange-Download", "none")
				case "missing TLS":
					res.TLS = nil
				case "legacy TLS":
					state.Version = tls.VersionTLS12
				case "unverified":
					state.VerifiedChains = nil
				case "denied":
					res.StatusCode = 403
				case "invalid grant":
					h.Del("Continuity-Packet")
				}
				return res, nil
			})
			p := &Pool{paths: [][2]exchange.Path{
				{{Address: "[::1]:443", Transport: blocked}, {Address: "[::1]:443", Transport: blocked}},
				{{Address: "127.0.0.1:443", Transport: blocked}, {Address: "127.0.0.1:443", Transport: tr}},
			}}
			check := p.CheckManagedPacket
			if mode == "standalone" {
				check = p.CheckStreamPacket
			}
			_, route, err := check(t.Context(), false, blocked)
			if mode == "valid" && (err != nil || !route.H2 || route.Address != "127.0.0.1:443") {
				t.Fatal("wrong authenticated route", err)
			}
			c := p.Client(12 * time.Second)
			if i, ok := c.StartPath(); ok != (mode == "valid") || ok && i != 3 {
				t.Fatalf("unexpected hint %d %v", i, ok)
			}
			for _, v := range c.OpenedPaths() {
				if v {
					t.Fatal("preflight authorized a destination")
				}
			}
		})
	}
}
