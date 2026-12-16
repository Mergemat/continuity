package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newIdentity(t *testing.T) string {
	t.Helper()
	id := filepath.Join(t.TempDir(), "identity")
	if err := Generate(id, "127.0.0.1,::1"); err != nil {
		t.Fatal(err)
	}
	return id
}

// Reissue with the same private key and a different certificate fingerprint.
func reissue(t *testing.T, id string, change func(*x509.Certificate)) string {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(id+".pem", id+".key")
	if err != nil {
		t.Fatal(err)
	}
	leaf := pair.Leaf
	leaf.NotAfter = leaf.NotAfter.Add(-time.Minute)
	if change != nil {
		change(leaf)
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, leaf.PublicKey, pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(id + ".key")
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "reissued")
	if err := os.WriteFile(out+".key", key, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out+".pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestLoadRejectsInvalidIdentities(t *testing.T) {
	gateway, device := newIdentity(t), newIdentity(t)
	reused := reissue(t, device, nil)
	nonSigning := reissue(t, device, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment })
	ca := reissue(t, device, func(c *x509.Certificate) { c.BasicConstraintsValid, c.IsCA = true, true })
	for _, tc := range []struct {
		name   string
		id     string
		peers  []string
		server bool
	}{
		{"same key on both endpoints", device, []string{reused + ".pem"}, false},
		{"same key on two devices", gateway, []string{device + ".pem", reused + ".pem"}, true},
		{"non-signing peer", gateway, []string{nonSigning + ".pem"}, true},
		{"non-signing local certificate", nonSigning, []string{gateway + ".pem"}, false},
		{"CA as peer", gateway, []string{ca + ".pem"}, true},
		{"CA as local certificate", ca, []string{gateway + ".pem"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := Load(tc.id, tc.peers, tc.server); err == nil {
				t.Fatal("accepted invalid identity configuration")
			}
		})
	}
}

func TestDevicePolicyPins(t *testing.T) {
	gateway, first, second := newIdentity(t), newIdentity(t), newIdentity(t)
	// Absence of a KeyUsage restriction still permits signing.
	second = reissue(t, second, func(c *x509.Certificate) { c.KeyUsage = 0 })
	server, pins, err := Load(gateway, []string{first + ".pem", second + ".pem"}, true)
	if err != nil || len(pins) != 2 {
		t.Fatalf("loading two distinct devices: %v", err)
	}
	for i, id := range []string{first, second} {
		_, client := configs(t, gateway, id)
		if pins[i] != sha256.Sum256(client.Certificates[0].Leaf.Raw) {
			t.Fatalf("wrong policy pin for device %d", i)
		}
		if sErr, cErr := handshake(t, server, client); sErr != nil || cErr != nil {
			t.Fatalf("device %d: server=%v client=%v", i, sErr, cErr)
		}
	}
}

func configs(t *testing.T, gateway, device string) (server, client *tls.Config) {
	t.Helper()
	server, devices, err := Load(gateway, []string{device + ".pem"}, true)
	if err != nil {
		t.Fatal(err)
	}
	client, gateways, err := Load(device, []string{gateway + ".pem"}, false)
	if err != nil {
		t.Fatal(err)
	}
	client.ServerName = "127.0.0.1"
	if len(devices) != 1 || devices[0] != sha256.Sum256(client.Certificates[0].Leaf.Raw) ||
		len(gateways) != 1 || gateways[0] != sha256.Sum256(server.Certificates[0].Leaf.Raw) {
		t.Fatal("expected the full SHA-256 leaf certificate pins")
	}
	return server, client
}

// TLS 1.3 clients can finish before the server verifies their certificate.
// Check each endpoint's own result, using buffered loopback sockets for alerts.
func handshake(t *testing.T, server, client *tls.Config) (serverErr, clientErr error) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	a, err := net.DialTimeout("tcp4", l.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- tls.Server(b, server).HandshakeContext(ctx) }()
	clientErr = tls.Client(a, client).HandshakeContext(ctx)
	serverErr = <-done
	if ctx.Err() != nil {
		t.Fatalf("handshake timeout: server=%v client=%v", serverErr, clientErr)
	}
	return serverErr, clientErr
}

func TestPinnedTLS(t *testing.T) {
	gateway, device := newIdentity(t), newIdentity(t)
	server, client := configs(t, gateway, device)
	if server.MinVersion != tls.VersionTLS13 || client.MinVersion != tls.VersionTLS13 ||
		!server.SessionTicketsDisabled || !client.SessionTicketsDisabled || client.InsecureSkipVerify ||
		server.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatal("expected TLS 1.3, mandatory client authentication and no tickets")
	}
	for _, ip := range []string{"127.0.0.1", "::1"} {
		c := client.Clone()
		c.ServerName = ip
		if sErr, cErr := handshake(t, server, c); sErr != nil || cErr != nil {
			t.Fatalf("valid peer %s: server=%v client=%v", ip, sErr, cErr)
		}
	}
	t.Run("wrong IP", func(t *testing.T) {
		c := client.Clone()
		c.ServerName = "127.0.0.2"
		_, err := handshake(t, server, c)
		if _, ok := errors.AsType[x509.HostnameError](err); !ok {
			t.Fatalf("expected IP verification error, got %v", err)
		}
	})
	t.Run("no client certificate", func(t *testing.T) {
		c := client.Clone()
		c.Certificates = nil
		err, _ := handshake(t, server, c)
		if err == nil || !strings.Contains(err.Error(), "didn't provide a certificate") {
			t.Fatalf("expected missing client certificate error, got %v", err)
		}
	})
	t.Run("TLS 1.2 only", func(t *testing.T) {
		for _, legacyClient := range []bool{false, true} {
			s, c := server.Clone(), client.Clone()
			legacy := s
			if legacyClient {
				legacy = c
			}
			legacy.MinVersion, legacy.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
			sErr, cErr := handshake(t, s, c)
			if sErr == nil || cErr == nil || !strings.Contains(sErr.Error(), "versions") {
				t.Fatalf("expected TLS version rejection: server=%v client=%v", sErr, cErr)
			}
		}
	})
}

func TestPeerVerification(t *testing.T) {
	gateway, device := newIdentity(t), newIdentity(t)
	for _, peer := range []string{"gateway", "device"} {
		t.Run(peer, func(t *testing.T) {
			verifyDevice := peer == "device"
			peerID, wrongUsage := gateway, x509.ExtKeyUsageClientAuth
			if verifyDevice {
				peerID, wrongUsage = device, x509.ExtKeyUsageServerAuth
			}
			verify := func(t *testing.T, s, c *tls.Config) error {
				t.Helper()
				sErr, cErr := handshake(t, s, c)
				if verifyDevice {
					return sErr
				}
				return cErr
			}
			t.Run("untrusted", func(t *testing.T) {
				s, c := configs(t, gateway, device)
				other := newIdentity(t)
				if verifyDevice {
					_, c = configs(t, gateway, other)
				} else {
					s, _ = configs(t, other, device)
				}
				err := verify(t, s, c)
				if _, ok := errors.AsType[x509.UnknownAuthorityError](err); !ok {
					t.Fatalf("expected untrusted peer error, got %v", err)
				}
			})
			t.Run("reissued certificate with same key", func(t *testing.T) {
				s, c := configs(t, gateway, device)
				other := reissue(t, peerID, nil)
				// Even if the root pool is widened, the pin must still match.
				if verifyDevice {
					_, c = configs(t, gateway, other)
					s.ClientCAs.AddCert(c.Certificates[0].Leaf)
				} else {
					s, _ = configs(t, other, device)
					c.RootCAs.AddCert(s.Certificates[0].Leaf)
				}
				if err := verify(t, s, c); err == nil || err.Error() != "unexpected peer certificate" {
					t.Fatalf("expected pin mismatch, got %v", err)
				}
			})
			t.Run("expired", func(t *testing.T) {
				s, c := configs(t, gateway, device)
				verifier := c
				if verifyDevice {
					verifier = s
				}
				verifier.Time = func() time.Time { return time.Now().Add((DefaultDays + 1) * 24 * time.Hour) }
				err := verify(t, s, c)
				if invalid, ok := errors.AsType[x509.CertificateInvalidError](err); !ok || invalid.Reason != x509.Expired {
					t.Fatalf("expected expired certificate error, got %v", err)
				}
			})
			t.Run("wrong role", func(t *testing.T) {
				other := reissue(t, peerID, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{wrongUsage} })
				serverID, clientID := gateway, device
				if verifyDevice {
					clientID = other
				} else {
					serverID = other
				}
				s, c := configs(t, serverID, clientID)
				err := verify(t, s, c)
				if invalid, ok := errors.AsType[x509.CertificateInvalidError](err); !ok || invalid.Reason != x509.IncompatibleUsage {
					t.Fatalf("expected extended key usage error, got %v", err)
				}
			})
		})
	}
}

func TestExistingCertificatePreserved(t *testing.T) {
	id := filepath.Join(t.TempDir(), "gateway")
	if err := os.WriteFile(id+".pem", []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Generate(id, "192.0.2.1"); !errors.Is(err, os.ErrExist) {
		t.Fatal("expected a conflict", err)
	}
	if b, err := os.ReadFile(id + ".pem"); err != nil || string(b) != "existing" {
		t.Fatal("overwrote certificate")
	}
	if _, err := os.Lstat(id + ".key"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("left an unrelated private key")
	}
}

func TestLifetimePreflight(t *testing.T) {
	gateway, good := newIdentity(t), newIdentity(t)
	for _, future := range []bool{false, true} {
		want := "expired"
		if future {
			want = "not valid yet"
		}
		unusable := reissue(t, newIdentity(t), func(c *x509.Certificate) {
			if future {
				c.NotBefore = time.Now().Add(time.Hour)
			} else {
				c.NotAfter = time.Now().Add(-time.Second)
			}
		})
		for _, server := range []bool{true, false} {
			for _, local := range []bool{true, false} {
				id, peer := gateway, unusable
				if local {
					id, peer = peer, id
				}
				if _, _, err := Load(id, []string{peer + ".pem"}, server); err == nil || !strings.Contains(err.Error(), want) {
					t.Fatal("invalid date accepted", server, local, err)
				}
			}
		}
		// Indexes must stay aligned with gateway policies. An expired
		// device never prevents a valid neighbor from authenticating.
		s, pins, err := Load(gateway, []string{unusable + ".pem", good + ".pem"}, true)
		if err != nil || len(pins) != 2 {
			t.Fatal("invalid multi-device config", err)
		}
		_, c := configs(t, gateway, good)
		if pins[1] != sha256.Sum256(c.Certificates[0].Leaf.Raw) {
			t.Fatal("pin order changed")
		}
		if a, b := handshake(t, s, c); a != nil || b != nil {
			t.Fatal(a, b)
		}
		pair, err := tls.LoadX509KeyPair(unusable+".pem", unusable+".key")
		if err != nil {
			t.Fatal(err)
		}
		c = c.Clone()
		c.Certificates = []tls.Certificate{pair}
		if a, _ := handshake(t, s, c); a == nil {
			t.Fatal("out-of-date device authenticated")
		}
	}
}
