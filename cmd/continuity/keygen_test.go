package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestKeygenLifetime(t *testing.T) {
	for _, tc := range []struct {
		label string
		args  []string
		days  int
	}{
		{"default", nil, 7},
		{"one", []string{"-days", "1"}, 1},
		{"longer", []string{"-days", "90"}, 90},
		{"upper", []string{"-days", "365"}, 365},
		{"zero", []string{"-days", "0"}, 0},
		{"negative", []string{"-days", "-1"}, 0},
		{"over", []string{"-days", "366"}, 0},
	} {
		t.Run(tc.label, func(t *testing.T) {
			prefix := filepath.Join(t.TempDir(), "identity")
			args := append([]string{"keygen", "-id", prefix, "-ips", "192.0.2.10"}, tc.args...)
			start := time.Now().Truncate(time.Second)
			err := run(t.Context(), args)
			if tc.days == 0 {
				if err == nil {
					t.Fatal("accepted invalid certificate lifetime")
				}
				for _, suffix := range []string{".key", ".pem"} {
					if _, err := os.Stat(prefix + suffix); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("unexpected output for invalid lifetime: %v", err)
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			pair, err := tls.LoadX509KeyPair(prefix+".pem", prefix+".key")
			if err != nil {
				t.Fatal(err)
			}
			cert, err := x509.ParseCertificate(pair.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			issued := cert.NotAfter.Add(-24 * time.Hour * time.Duration(tc.days))
			if issued.Before(start) || issued.After(time.Now()) || cert.VerifyHostname("192.0.2.10") != nil {
				t.Fatalf("incorrect validity or IP for %d days", tc.days)
			}
			if err := run(t.Context(), args); !errors.Is(err, os.ErrExist) {
				t.Fatal("keygen must not replace an identity")
			}
		})
	}
}
