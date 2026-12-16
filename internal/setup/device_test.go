package setup

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
)

func deviceTestPair(t *testing.T, change func(*x509.Certificate)) (cert, key []byte) {
	t.Helper()
	pub, priv, err := identity.NewPair("192.0.2.1,2001:db8::1", 90)
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		leaf, err := x509.ParseCertificate(pub.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := x509.ParsePKCS8PrivateKey(priv.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		change(leaf)
		pub.Bytes, err = x509.CreateCertificate(rand.Reader, leaf, leaf, leaf.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
	}
	return pem.EncodeToMemory(pub), pem.EncodeToMemory(priv)
}

func TestDeviceProvision(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), ".config", "celare")
	dir := filepath.Join(cfg, "continuity", "Mac_1")
	device, err := PrepareDevice(cfg, "Mac_1")
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(device)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 || len(block.Headers) != 0 {
		t.Fatal("expected only the public device certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(leaf.NotAfter); left > 90*24*time.Hour || left < 90*24*time.Hour-time.Minute {
		t.Fatalf("unexpected validity: %v", left)
	}
	gateway, key := deviceTestPair(t, nil)
	if err := SaveGateway(cfg, "Mac_1", "192.0.2.1", gateway); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{cfg, filepath.Dir(dir), dir, dir + "/device.key", dir + "/device.pem", dir + "/gateway.pem"} {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		want := os.FileMode(0600)
		if info.IsDir() {
			want = 0700
		}
		if info.Mode().Perm() != want {
			t.Fatalf("%s mode %o, want %o", path, info.Mode().Perm(), want)
		}
	}
	again, err := PrepareDevice(cfg, "Mac_1")
	if err != nil || !bytes.Equal(again, device) {
		t.Fatal("changed device on retry", err)
	}
	before, err := os.Stat(dir + "/gateway.pem")
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveGateway(cfg, "Mac_1", "2001:db8::1", bytes.TrimSpace(gateway)); err != nil {
		t.Fatal(err)
	}
	other, _ := deviceTestPair(t, nil)
	if err := SaveGateway(cfg, "Mac_1", "192.0.2.1", other); err == nil {
		t.Fatal("replaced an existing gateway pin")
	}
	after, err := os.Stat(dir + "/gateway.pem")
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("pin file was replaced", err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 3 {
		t.Fatal("unexpected device directory contents", err)
	}

	// Exercise the actual TLS loaders and a handshake entirely in memory.
	server := filepath.Join(t.TempDir(), "gateway")
	if err := os.WriteFile(server+".pem", gateway, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(server+".key", key, 0600); err != nil {
		t.Fatal(err)
	}
	s, _, err := identity.Load(server, []string{dir + "/device.pem"}, true)
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := identity.Load(dir+"/device", []string{dir + "/gateway.pem"}, false)
	if err != nil {
		t.Fatal(err)
	}
	c.ServerName = "192.0.2.1"
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	done := make(chan error, 1)
	go func() { done <- tls.Server(a, s).HandshakeContext(ctx) }()
	if err := tls.Client(b, c).HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestDeviceRejectsUnsafePaths(t *testing.T) {
	for _, name := range []string{"", ".", "..", "x/y", "-a", "Mac.1", strings.Repeat("a", 49)} {
		if _, err := PrepareDevice(t.TempDir(), name); err == nil {
			t.Errorf("accepted name %q", name)
		}
	}
	gateway, _ := deviceTestPair(t, nil)
	for _, item := range []string{"config", "continuity", "mac", "device.pem", "device.key", "gateway.pem"} {
		t.Run(item, func(t *testing.T) {
			cfg := filepath.Join(t.TempDir(), "config")
			dir := filepath.Join(cfg, "continuity", "mac")
			if _, err := PrepareDevice(cfg, "mac"); err != nil {
				t.Fatal(err)
			}
			if err := SaveGateway(cfg, "mac", "192.0.2.1", gateway); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, item)
			switch item {
			case "config":
				path = cfg
			case "continuity":
				path = filepath.Dir(dir)
			case "mac":
				path = dir
			}
			if err := os.Rename(path, path+".real"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path+".real", path); err != nil {
				t.Fatal(err)
			}
			if pub, err := PrepareDevice(cfg, "mac"); err == nil || pub != nil {
				t.Fatal("accepted symlink before provisioning")
			}
			if err := SaveGateway(cfg, "mac", "192.0.2.1", gateway); err == nil {
				t.Fatal("accepted symlink during pinning")
			}
		})
	}
}

func TestDeviceConcurrentSetup(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "celare")
	gateway, _ := deviceTestPair(t, nil)
	var wg sync.WaitGroup
	var results [6][]byte
	for i := range results {
		wg.Go(func() {
			pub, err := PrepareDevice(cfg, "mac")
			if err != nil {
				t.Error(err)
				return
			}
			results[i] = pub
			if err := SaveGateway(cfg, "mac", "192.0.2.1", gateway); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	for _, result := range results {
		if result == nil || !bytes.Equal(result, results[0]) {
			t.Fatal("concurrent setup did not return one device identity")
		}
	}
}

func TestDeviceRejectsInvalidIdentity(t *testing.T) {
	cert, key := deviceTestPair(t, nil)
	expired, expiredKey := deviceTestPair(t, func(leaf *x509.Certificate) {
		leaf.NotAfter = time.Now().Add(-time.Second)
	})
	serverOnly, serverKey := deviceTestPair(t, func(leaf *x509.Certificate) {
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	})
	for _, tc := range []struct {
		name      string
		cert, key []byte
		mode      os.FileMode
	}{
		{"missing-key", cert, nil, 0600},
		{"missing-cert", nil, key, 0600},
		{"mismatched", cert, serverKey, 0600},
		{"expired", expired, expiredKey, 0600},
		{"server-only", serverOnly, serverKey, 0600},
		{"exposed-key", cert, key, 0644},
		{"private-data-in-cert", bytes.Join([][]byte{key, cert}, nil), key, 0600},
		{"unsafe-dir", cert, key, 0600},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := t.TempDir()
			dir := filepath.Join(cfg, "continuity", "mac")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if tc.name == "unsafe-dir" {
				if err := os.Chmod(dir, 0755); err != nil {
					t.Fatal(err)
				}
			}
			files := map[string][]byte{dir + "/device.key": tc.key, dir + "/device.pem": tc.cert}
			for path, data := range files {
				if data == nil {
					continue
				}
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, tc.mode); err != nil {
					t.Fatal(err)
				}
			}
			if pub, err := PrepareDevice(cfg, "mac"); err == nil || pub != nil {
				t.Fatal("invalid device accepted")
			}
			for path, data := range files {
				got, err := os.ReadFile(path)
				if data == nil && !errors.Is(err, os.ErrNotExist) || data != nil && (err != nil || !bytes.Equal(data, got)) {
					t.Fatal("changed file", path)
				}
			}
		})
	}
}

func TestDeviceRejectsInvalidGateway(t *testing.T) {
	cfg := t.TempDir()
	cert, key := deviceTestPair(t, nil)
	if err := SaveGateway(cfg, "mac", "192.0.2.1", cert); err == nil {
		t.Fatal("pinned without device identity")
	}
	local, err := PrepareDevice(cfg, "mac")
	if err != nil {
		t.Fatal(err)
	}
	expired, _ := deviceTestPair(t, func(leaf *x509.Certificate) { leaf.NotAfter = time.Now().Add(-time.Second) })
	clientOnly, _ := deviceTestPair(t, func(leaf *x509.Certificate) { leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} })
	ca, _ := deviceTestPair(t, func(leaf *x509.Certificate) { leaf.IsCA, leaf.BasicConstraintsValid = true, true })
	for _, tc := range []struct {
		ip   string
		data []byte
	}{
		{"192.0.2.2", cert}, {"example.org", cert}, {"127.0.0.1", local},
		{"192.0.2.1", nil}, {"192.0.2.1", key}, {"192.0.2.1", expired},
		{"192.0.2.1", ca}, {"192.0.2.1", clientOnly},
		{"192.0.2.1", bytes.Repeat(cert, 2)},
		{"192.0.2.1", bytes.Join([][]byte{cert, key}, nil)},
		{"192.0.2.1", bytes.Join([][]byte{key, cert}, nil)},
	} {
		if err := SaveGateway(cfg, "mac", tc.ip, tc.data); err == nil {
			t.Fatal("accepted invalid gateway", tc.ip)
		}
	}
	if _, err := os.Stat(filepath.Join(cfg, "continuity", "mac", "gateway.pem")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid pin was written")
	}
}

func TestInvalidSelfSignature(t *testing.T) {
	cert, _ := deviceTestPair(t, nil)
	block, _ := pem.Decode(cert)
	block.Bytes[len(block.Bytes)-1] ^= 1
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		t.Fatal("test must retain valid DER", err)
	}
	if _, err := verifyLeaf(pem.EncodeToMemory(block), x509.ExtKeyUsageServerAuth, "192.0.2.1"); err == nil || !strings.Contains(err.Error(), "self-signed") {
		t.Fatal("accepted damaged self-signature", err)
	}
}
