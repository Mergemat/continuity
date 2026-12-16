package setup

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPairingDeadline(t *testing.T) {
	end := time.Now().UTC().Truncate(time.Second).Add(time.Hour)
	for _, role := range []string{"device", "gateway"} {
		t.Run(role, func(t *testing.T) {
			dir := t.TempDir()
			base := filepath.Join(dir, "continuity", "test")
			if err := os.MkdirAll(base, 0700); err != nil {
				t.Fatal(err)
			}
			issue := func(name string) ([]byte, []byte) {
				return deviceTestPair(t, func(c *x509.Certificate) {
					if name == role {
						c.NotAfter = end
					}
				})
			}
			device, key := issue("device")
			gateway, _ := issue("gateway")
			for name, data := range map[string][]byte{"device.pem": device, "device.key": key} {
				if err := os.WriteFile(filepath.Join(base, name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				if got, err := savePairing(dir, "test", "192.0.2.1", gateway); err != nil || got != end {
					t.Fatal("wrong pairing deadline", got, err)
				}
			}
			other, _ := issue("gateway")
			if got, err := savePairing(dir, "test", "192.0.2.1", other); err == nil || !got.IsZero() {
				t.Fatal("accepted a different pairing")
			}
		})
	}
}

func TestSavedPairingExpiry(t *testing.T) {
	for _, role := range []string{"device", "gateway", "future"} {
		t.Run(role, func(t *testing.T) {
			dir := t.TempDir()
			o, err := parseOptions([]string{"root@192.0.2.1"})
			if err != nil || o.destination() != nil {
				t.Fatal("bad fixture")
			}
			base := filepath.Join(dir, "continuity", o.device)
			if err := os.MkdirAll(base, 0700); err != nil {
				t.Fatal(err)
			}
			config := fmt.Sprintf("[[node]]\nname='My VPS'\nlink='continuity://%s@192.0.2.1:8443?stream=1&udp=1'\n", o.device)
			if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(config), 0600); err != nil {
				t.Fatal(err)
			}
			issue := func(name string) ([]byte, []byte) {
				return deviceTestPair(t, func(c *x509.Certificate) {
					c.IPAddresses = c.IPAddresses[:1]
					if name == role {
						c.NotAfter = time.Now().Add(-time.Second)
					}
					if name == "gateway" && role == "future" {
						c.NotBefore = time.Now().Add(time.Hour)
					}
				})
			}
			cert, key := issue("device")
			gateway, _ := issue("gateway")
			files := map[string][]byte{"device.pem": cert, "device.key": key, "gateway.pem": gateway}
			for name, data := range files {
				if err := os.WriteFile(filepath.Join(base, name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			var out bytes.Buffer
			e := appRun(&out, func(progress func(int, string)) error {
				progress(1, "hidden")
				_, e := existingPairing(dir, &o)
				if e == nil || errors.Is(e, errPairingExpired) != (role != "future") {
					t.Fatalf("wrong diagnosis %v", e)
				}
				return fmt.Errorf("hidden: %w", e)
			})
			want := "pairing_expired"
			if role == "future" {
				want = "setup_failed"
			}
			if e == nil || out.String() != "[1/4]\n[error:"+want+"]\n" {
				t.Fatalf("unexpected event %q", out.String())
			}
			for name, data := range files {
				if got, e := os.ReadFile(filepath.Join(base, name)); e != nil || !bytes.Equal(got, data) {
					t.Fatal("pairing changed", name)
				}
			}
		})
	}
}
