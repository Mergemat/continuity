package relay

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
)

func TestStreamPacketCapability(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte("device")}
	for _, tc := range []struct {
		name           string
		proto          int
		udp, delivery  []string
		denied, repair bool
		want           int
	}{
		{"valid", 3, []string{"1"}, []string{deliveryVersion}, false, false, 204},
		{"ordered H2", 2, []string{"1"}, []string{deliveryH2}, false, false, 204},
		{"denied H2", 2, []string{"1"}, []string{deliveryH2}, true, false, 403},
		{"missing UDP", 3, nil, []string{deliveryVersion}, false, false, 400},
		{"disabled UDP", 3, []string{"0"}, []string{deliveryVersion}, false, false, 400},
		{"duplicate UDP", 3, []string{"1", "1"}, []string{deliveryVersion}, false, false, 400},
		{"HTTP/2", 2, []string{"1"}, []string{deliveryVersion}, false, false, 400},
		{"duplicate delivery", 3, []string{"1"}, []string{deliveryVersion, deliveryVersion}, false, false, 400},
		{"unknown delivery", 3, []string{"1"}, []string{"unknown"}, false, false, 400},
		{"permission denied", 3, []string{"1"}, []string{deliveryVersion}, true, false, 403},
		{"conflicting repair", 3, []string{"1"}, []string{deliveryVersion}, false, true, 400},
		{"ordinary", 3, []string{"1"}, nil, false, false, 204},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := (Device{Web: true, UDP: !tc.denied}).policy()
			if err != nil {
				t.Fatal(err)
			}
			g := NewGateway(t.Context(), map[identity.Pin]Policy{sha256.Sum256(cert.Raw): p})
			defer g.Close()
			r := httptest.NewRequest(http.MethodHead, "https://localhost/packet", nil)
			r.ProtoMajor = tc.proto
			r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}
			for _, v := range tc.udp {
				r.Header.Add("Continuity-UDP", v)
			}
			for _, v := range tc.delivery {
				r.Header.Add(deliveryHeader, v)
			}
			if tc.repair {
				r.Header.Set(repairHeader, repairVersion)
			}
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code != tc.want || (w.Header().Get("Continuity-Packet") == "1") != (tc.want == 204) {
				t.Fatalf("unexpected response %d", w.Code)
			}
			h := w.Header()
			if tc.proto == 2 && tc.want == 204 {
				if h.Get("Exchange-Start") != "prefix-1" || h.Get("Exchange-Download") != "cursor-1" {
					t.Fatal("no TCP opening hint on the authenticated stream transport")
				}
			} else if h.Get("Exchange-Start") != "" || h.Get("Exchange-Download") != "" {
				t.Fatal("hint outside an ordered HTTP/2 grant")
			}
			echo := w.Header().Values(deliveryHeader)
			if tc.want == 204 && len(tc.delivery) > 0 {
				if len(echo) != 1 || echo[0] != tc.delivery[0] {
					t.Fatal("missing delivery confirmation")
				}
			} else if len(echo) > 0 {
				t.Fatal("unexpected delivery confirmation")
			}
		})
	}
}

func TestStreamPacketPreflight(t *testing.T) {
	l, p, cfg, _ := startLab(t, "v6", 1)
	l.v6.mute.Store(true)
	paths, err := link.NewPool(t.Context(), cfg, new(net.Dialer), l.client.Remote, l.client.Remote, l.client.AlternateRemote)
	if err != nil {
		t.Fatal(err)
	}
	defer paths.Close()
	disableUnpairedTCP(paths, l.client)
	if _, _, err := paths.CheckStreamPacket(t.Context(), false, p); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	warm := p.warm(l.client.AlternateRemote)
	p.mu.Unlock()
	if !warm || l.session() != nil || l.calls.Load() != 0 {
		t.Fatal("expected a warm backup without an association or destination dial")
	}
}
