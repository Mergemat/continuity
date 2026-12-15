package relay

import (
	"context"
	"continuity.local/continuity/exchange"
	"continuity.local/continuity/internal/identity"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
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
		{true, true, true, true, 204}, {true, false, false, true, 204},
		{true, false, true, true, 403}, {false, false, false, true, 403}, {true, true, false, false, 403},
	} {
		cert := &x509.Certificate{Raw: []byte("device")}
		p := Policy{Web: tc.web, Limit: 1}
		if tc.allowUDP {
			p.DialUDP = dialPublicUDP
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
		g.Close()
		if w.Code != tc.want || (w.Header().Get("Continuity-Packet") == "1") != (tc.want == 204) || len(g.active) != 0 || len(g.udp) != 0 {
			t.Errorf("bad admission %+v, got %d", tc, w.Code)
		}
	}
}
