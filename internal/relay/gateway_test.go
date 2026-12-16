package relay

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/identity"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGatewayAdmission(t *testing.T) {
	var dials atomic.Int32
	dest := listener(t)
	dial := func(ctx context.Context, addr string) (exchange.Endpoint, error) {
		dials.Add(1)
		return dialTCP(ctx, dest.Addr().String())
	}
	keyFor := func(name string) identity.Pin { return sha256.Sum256([]byte(name)) }
	ps := map[identity.Pin]Policy{keyFor("A"): {Dial: dial, Limit: 1}, keyFor("B"): {Dial: dial, Limit: 1}}
	g := NewGateway(t.Context(), ps)
	defer g.Close()
	open := func(who, id, host string) int {
		r := httptest.NewRequest("HEAD", "https://localhost/"+strings.Repeat(id, 32), nil)
		cert := &x509.Certificate{Raw: []byte(who)}
		r.ProtoMajor = 2
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}
		r.Header.Set("Exchange-Target", host)
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w.Code
	}
	if open("A", "a", "first") != 200 {
		t.Fatal("initial open")
	}
	g.resize(1)
	if open("A", "a", "first") != 200 || open("B", "a", "first") != 429 {
		t.Fatal("memory pressure must keep existing sessions and reject new ones")
	}
	g.resize(1024)
	if g.IncomingStreams() != 2*len(ps)+128 {
		t.Fatal("stream allowance must cover sessions, uploads and cleanup")
	}
	for _, tc := range []struct {
		device, id, target string
		want               int
	}{
		{"A", "a", "first", 200}, {"A", "a", "first", 200}, {"A", "a", "second", 409},
		{"A", "b", "first", 429}, {"B", "a", "first", 200}, {"C", "a", "first", 403},
	} {
		if got := open(tc.device, tc.id, tc.target); got != tc.want {
			t.Errorf("got %d for %+v", got, tc)
		}
	}
	if dials.Load() != 2 {
		t.Fatal("extra downstream connections", dials.Load())
	}
	g.expire(time.Now().Add(2 * time.Minute))
	deadline := time.Now().Add(time.Second)
	for {
		g.mu.Lock()
		n := len(g.active)
		g.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("leaked slot")
		}
		time.Sleep(time.Millisecond)
	}
	if open("A", "a", "first") != 410 || open("A", "b", "first") != 200 {
		t.Fatal("bad admission after expiry")
	}
}

func TestPacketCapability(t *testing.T) {
	for _, tc := range []struct {
		web, allowUDP, askUDP, known bool
		want                         int
	}{
		{true, true, true, true, 204}, {true, true, false, true, 204}, {true, false, false, true, 204},
		{true, false, true, true, 403}, {false, false, false, true, 403}, {true, true, false, false, 403},
	} {
		cert := &x509.Certificate{Raw: []byte("device")}
		p := Policy{Web: tc.web, Limit: 1}
		if tc.web {
			d := Device{Web: true, TCPPorts: "22", UDP: tc.allowUDP}
			if tc.allowUDP {
				d.UDPPorts = "3478"
			}
			var err error
			p, err = d.policy()
			if err != nil {
				t.Fatal(err)
			}
		}
		policies := map[identity.Pin]Policy{}
		if tc.known {
			policies[sha256.Sum256(cert.Raw)] = p
		}
		g := NewGateway(t.Context(), policies)
		r := httptest.NewRequest("HEAD", "https://localhost/packet", nil)
		r.ProtoMajor = 2
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}
		if tc.askUDP {
			r.Header.Set("Continuity-UDP", "1")
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Header().Get("Continuity-TCP-Ports") != "" || w.Header().Get("Continuity-UDP-Ports") != "" {
			t.Fatal("unsolicited permissions")
		}
		r.Header.Set("Continuity-Ports", "1")
		requested := httptest.NewRecorder()
		g.ServeHTTP(requested, r)
		h := requested.Header()
		if requested.Code != tc.want || (h.Get("Continuity-TCP-Ports") == "22") != (tc.want == 204) || (h.Get("Continuity-UDP-Ports") == "3478") != (tc.want == 204 && tc.askUDP) {
			t.Errorf("wrong permissions for %+v: %v", tc, h)
		}
		g.Close()
		if w.Code != tc.want || (w.Header().Get("Continuity-Packet") == "1") != (tc.want == 204) || len(g.active) != 0 || len(g.udp) != 0 {
			t.Errorf("bad admission %+v, got %d", tc, w.Code)
		}
	}
}

func TestGatewayAbortReclaimsOnlyOwnedSlot(t *testing.T) {
	dest := listener(t)
	var dials atomic.Int32
	dial := func(ctx context.Context, _ string) (exchange.Endpoint, error) {
		dials.Add(1)
		return dialTCP(ctx, dest.Addr().String())
	}
	a, b := sha256.Sum256([]byte("A")), sha256.Sum256([]byte("B"))
	g := NewGateway(t.Context(), map[identity.Pin]Policy{a: {Dial: dial, Limit: 1}, b: {Dial: dial, Limit: 1}})
	defer g.Close()
	request := func(who, method, id, suffix, body string) int {
		req := httptest.NewRequest(method, "https://localhost/"+strings.Repeat(id, 32)+suffix, strings.NewReader(body))
		cert := &x509.Certificate{Raw: []byte(who)}
		req.ProtoMajor = 3
		if body == "unknown" {
			req.ContentLength = -1
		}
		req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, req)
		if method == "HEAD" && w.Code == 200 && w.Header().Get("Exchange-Abort") != "1" {
			t.Fatal("missing capability")
		}
		return w.Code
	}
	for _, tc := range []struct {
		who, method, id, suffix, body string
		status                        int
	}{
		{"A", "HEAD", "a", "", "", 200},
		{"A", "DELETE", "a", "", "", 409},
		{"B", "POST", "a", "/abort", "", 404},
		{"C", "POST", "a", "/abort", "", 403},
		{"A", "POST", "a", "/abort", "unexpected", 400},
		{"A", "POST", "a", "/abort", "unknown", 400},
		{"A", "POST", "a", "/abort?x=1", "", 400},
		{"A", "HEAD", "b", "", "", 429},
		{"A", "POST", "a", "/abort", "", 204},
	} {
		if got := request(tc.who, tc.method, tc.id, tc.suffix, tc.body); got != tc.status {
			t.Fatalf("%+v: %d", tc, got)
		}
	}
	deadline := time.Now().Add(time.Second)
	for {
		g.mu.Lock()
		empty := len(g.active) == 0 && g.counts[a] == 0
		g.mu.Unlock()
		if empty {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("aborted flow still owns the slot")
		}
		time.Sleep(time.Millisecond)
	}
	if request("A", "POST", "a", "/abort", "") != 204 || request("A", "HEAD", "a", "", "") != 410 ||
		request("A", "HEAD", "b", "", "") != 200 || dials.Load() != 2 {
		t.Fatal("aborted session reopened or quota not reusable")
	}
}

func TestDeviceCapacity(t *testing.T) {
	for _, tc := range []struct {
		device Device
		want   int
	}{
		{Device{Web: true}, 12},
		{Device{Web: true, Limit: 67}, 67},
		{Device{Web: true, AutoLimit: true}, 1024},
	} {
		policy, err := tc.device.policy()
		if err != nil || policy.Limit != tc.want {
			t.Fatalf("policy limit %d, want %d, err %v", policy.Limit, tc.want, err)
		}
	}
}
