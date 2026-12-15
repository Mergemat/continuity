package relay

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"

	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/identity"
)

func TestRetryPacketCapability(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte("synthetic device")}
	denied := &x509.Certificate{Raw: []byte("web only")}
	pin := sha256.Sum256(cert.Raw)
	policy, err := (Device{Limit: 1, Web: true, UDP: true, TCPPorts: "8443", UDPPorts: "3478-3480"}).policy()
	if err != nil {
		t.Fatal(err)
	}
	policy.Dial = func(context.Context, string) (exchange.Endpoint, error) {
		t.Error("preflight attempted TCP dial")
		return nil, ErrDenied
	}
	policy.DialUDP = func(netip.AddrPort) (*net.UDPConn, error) {
		t.Error("preflight attempted UDP dial")
		return nil, ErrDenied
	}
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
		want   int
	}{
		{"valid", nil, 204},
		{"HTTP/2", func(r *http.Request) { r.ProtoMajor = 2 }, 400},
		{"unverified", func(r *http.Request) { r.TLS.VerifiedChains = nil }, 403},
		{"missing UDP", func(r *http.Request) { r.Header.Del("Continuity-UDP") }, 400},
		{"disabled UDP", func(r *http.Request) { r.Header.Set("Continuity-UDP", "0") }, 400},
		{"duplicate UDP", func(r *http.Request) { r.Header.Add("Continuity-UDP", "1") }, 400},
		{"empty repair", func(r *http.Request) { r.Header.Set(repairHeader, "") }, 400},
		{"parity", func(r *http.Request) { r.Header.Set(repairHeader, repairVersion) }, 400},
		{"unsupported", func(r *http.Request) { r.Header.Set(repairHeader, "retry-2") }, 400},
		{"duplicate repair", func(r *http.Request) { r.Header.Add(repairHeader, retryVersion) }, 400},
		{"conflicting repair", func(r *http.Request) { r.Header.Add(repairHeader, repairVersion) }, 400},
		{"ordered", func(r *http.Request) { r.Header.Set(deliveryHeader, deliveryVersion) }, 400},
		{"forbidden", func(r *http.Request) {
			r.TLS.VerifiedChains = [][]*x509.Certificate{{denied}}
			r.TLS.PeerCertificates = []*x509.Certificate{denied}
		}, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := NewGateway(t.Context(), map[identity.Pin]Policy{
				pin:                       policy,
				sha256.Sum256(denied.Raw): {Web: true, Limit: 1},
			})
			defer g.Close()
			// A check must work even at quota, with no new flow, dial or charge.
			g.mu.Lock()
			g.counts[pin] = policy.Limit
			g.mu.Unlock()
			for _, extended := range []bool{false, true} {
				r := httptest.NewRequest(http.MethodHead, "https://127.0.0.1/packet", nil)
				r.ProtoMajor = 3
				r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}
				r.Header.Set("Continuity-UDP", "1")
				r.Header.Set("Continuity-UDP-Repair", "retry-1")
				if extended {
					r.Header.Set("Continuity-Ports", "1")
				}
				if tc.change != nil {
					tc.change(r)
				}
				w := httptest.NewRecorder()
				g.ServeHTTP(w, r)
				if w.Code != tc.want {
					t.Fatalf("status %d, want %d", w.Code, tc.want)
				}
				want := make(http.Header)
				if tc.want == 204 {
					want.Set("Continuity-Packet", "1")
					want.Set("Continuity-UDP-Repair", "retry-1")
					if extended {
						want.Set("Continuity-Ports", "1")
						want.Set("Continuity-TCP-Ports", "8443")
						want.Set("Continuity-UDP-Ports", "3478-3480")
					}
				}
				for _, key := range []string{repairHeader, deliveryHeader, "Continuity-Packet", "Continuity-Ports", "Continuity-TCP-Ports", "Continuity-UDP-Ports"} {
					if !slices.Equal(w.Header().Values(key), want.Values(key)) {
						t.Errorf("extended=%t %s=%q, want %q", extended, key, w.Header().Values(key), want.Values(key))
					}
				}
			}
			g.mu.Lock()
			defer g.mu.Unlock()
			if g.counts[pin] != policy.Limit || len(g.counts) != 1 || len(g.active)+len(g.udp)+len(g.closed) != 0 {
				t.Fatal("preflight changed session state")
			}
		})
	}
}
