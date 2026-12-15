package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
	"github.com/Mergemat/continuity/internal/relay"
	"github.com/quic-go/quic-go/http3"
)

// Let the real gateway reach its session checks on both transports.
type carrierResponse struct{ *httptest.ResponseRecorder }

func (carrierResponse) SetReadDeadline(time.Time) error  { return nil }
func (carrierResponse) SetWriteDeadline(time.Time) error { return nil }
func (carrierResponse) HTTPStream() *http3.Stream        { panic("unexpected session") }

func TestCarrierGrant(t *testing.T) {
	// No slots and no existing sessions. A forwarded opening gets 429,
	// a forwarded resume gets 410, and the lab restriction returns 403.
	cert := &x509.Certificate{Raw: []byte("lab")}
	gateway := relay.NewGateway(t.Context(), map[identity.Pin]relay.Policy{
		sha256.Sum256(cert.Raw): {Web: true, Limit: 0, DialUDP: func(netip.AddrPort) (*net.UDPConn, error) {
			panic("unexpected UDP dial")
		}},
	})
	defer gateway.Close()
	for _, carrier := range []string{"h2", "h3"} {
		g := carrierGrant{gateway, carrier == "h2"}
		if !g.SupportsDatagrams() {
			t.Fatal("lost gateway datagram support")
		}
		for _, tc := range []struct {
			name, method, path string
			proto              int
			delivery           string
			wantH2, wantH3     int
		}{
			{"probe_h2", "HEAD", "/packet", 2, link.UDPDeliveryH2, 204, 403},
			{"probe_h3", "HEAD", "/packet", 3, link.UDPDeliveryStream, 403, 204},
			{"open_h2", "POST", "/udp", 2, link.UDPDeliveryH2, 429, 403},
			{"open_h3", "CONNECT", "/udp", 3, link.UDPDeliveryStream, 403, 429},
			{"resume_h2", "POST", "/udp", 2, link.UDPDeliveryH2, 410, 403},
			{"resume_h3", "CONNECT", "/udp", 3, link.UDPDeliveryStream, 403, 410},
			{"plain_probe_h2", "HEAD", "/packet", 2, "", 204, 204},
			{"plain_probe_h3", "HEAD", "/packet", 3, "", 204, 204},
			{"datagram", "CONNECT", "/udp", 3, "", 429, 429},
			{"retry", "CONNECT", "/udp", 3, "", 429, 429},
			{"other_post", "POST", "/0123456789abcdef0123456789abcdef/flow/1", 2, link.UDPDeliveryH2, 404, 404},
		} {
			t.Run(carrier+"/"+tc.name, func(t *testing.T) {
				r := httptest.NewRequest(tc.method, tc.path, nil)
				r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
				r.ProtoMajor = tc.proto
				if tc.method == "HEAD" {
					r.Header.Set("Continuity-UDP", "1")
				} else if tc.path == "/udp" {
					r.Header.Set("Continuity-UDP-Session", "new")
					if tc.method == "CONNECT" {
						r.Proto = "continuity-udp-v1"
					} else {
						r.ContentLength = -1
					}
					if strings.HasPrefix(tc.name, "resume_") {
						r.Header.Set("Continuity-UDP-Session", "0123456789abcdef0123456789abcdef")
						r.Header.Set("Continuity-UDP-Epoch", "1")
					}
				}
				if tc.name == "retry" {
					r.Header.Set(link.UDPRepairHeader, link.UDPRepairRetry)
				}
				if tc.delivery != "" {
					r.Header.Set(link.UDPDeliveryHeader, tc.delivery)
				}
				want := tc.wantH3
				if carrier == "h2" {
					want = tc.wantH2
				}
				w := carrierResponse{httptest.NewRecorder()}
				g.ServeHTTP(w, r)
				if w.Code != want {
					t.Fatalf("got %d, want %d", w.Code, want)
				}
			})
		}
	}
}
