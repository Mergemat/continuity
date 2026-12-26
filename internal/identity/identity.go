// Package identity loads explicit, device-specific mutual TLS pins.
package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
)

func LiteralIP(text string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(text)
	if err != nil || ip.Zone() != "" || ip.Unmap().IsUnspecified() || ip.Unmap().IsMulticast() {
		return netip.Addr{}, errors.New("expected a unicast IP literal")
	}
	return ip.Unmap(), nil
}

// The two endpoints generate different identities. Each peer receives
// only the other endpoint's public certificate through a trusted channel.
func Generate(id, ips string) error {
	return Write(id, ips, os.Stdout)
}

// Write creates the local identity and reports its public fingerprint to out.
func Write(id, ips string, out io.Writer) error {
	cert, key, err := newPair(ips)
	if err != nil {
		return err
	}
	// Avoid creating an unrelated private key next to an existing
	// public identity. Both writes still require exclusive creation.
	if _, err := os.Lstat(id + ".pem"); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		return &os.PathError{Op: "create", Path: id + ".pem", Err: os.ErrExist}
	}
	save := func(path string, block *pem.Block) error {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		err = pem.Encode(f, block)
		return errors.Join(err, f.Close())
	}
	if err := save(id+".key", key); err != nil {
		return err
	}
	if err := save(id+".pem", cert); err != nil {
		return err
	}
	fmt.Fprintf(out, "public certificate SHA-256 %x\n", sha256.Sum256(cert.Bytes))
	return nil
}

const DefaultDays = 90

// newPair generates a leaf certificate and its private key without writing
// files or printing a fingerprint. Only the certificate may be shared.
func newPair(ips string) (certificate, privateKey *pem.Block, err error) {
	var addresses []net.IP
	for _, text := range strings.Split(ips, ",") {
		ip, err := LiteralIP(strings.TrimSpace(text))
		if err != nil {
			return nil, nil, err
		}
		addresses = append(addresses, net.IP(ip.AsSlice()))
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	cert := &x509.Certificate{SerialNumber: serial, IPAddresses: addresses,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(DefaultDays * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		return nil, nil, err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return &pem.Block{Type: "CERTIFICATE", Bytes: der}, &pem.Block{Type: "PRIVATE KEY", Bytes: raw}, nil
}

type Pin = [sha256.Size]byte

func Load(id string, files []string, server bool) (*tls.Config, []Pin, error) {
	if len(files) == 0 || (!server && len(files) != 1) {
		return nil, nil, errors.New("invalid peer count")
	}
	cert, err := tls.LoadX509KeyPair(id+".pem", id+".key")
	if err != nil {
		return nil, nil, err
	}
	// Report an unusable identity before opening sockets. TLS continues
	// to verify the peer on every new connection, including after expiry.
	if cert.Leaf == nil {
		cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, nil, err
		}
	}
	now := time.Now()
	if err := checkLifetime(cert.Leaf, now); err != nil {
		return nil, nil, fmt.Errorf("local identity: %w", err)
	}
	// Reissuing a certificate changes its pin, but anyone with the same
	// private key can still authenticate as either identity.
	keys := make(map[Pin]bool)
	addIdentity := func(leaf *x509.Certificate) error {
		if leaf.IsCA || leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
			return errors.New("expected a TLS signing leaf certificate")
		}
		key := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		if keys[key] {
			return errors.New("gateway and devices must have distinct keys")
		}
		keys[key] = true
		return nil
	}
	if err := addIdentity(cert.Leaf); err != nil {
		return nil, nil, err
	}
	roots := x509.NewCertPool()
	trusted := make(map[Pin]bool)
	var pins []Pin
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, nil, err
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, nil, errors.New("expected one peer certificate")
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, err
		}
		if err := addIdentity(leaf); err != nil {
			return nil, nil, err
		}
		// Do not keep a multi-device server offline because an individual
		// device has expired. The handshake still rejects that device.
		if !server || len(files) == 1 {
			if err := checkLifetime(leaf, now); err != nil {
				return nil, nil, fmt.Errorf("pinned peer: %w", err)
			}
		}
		if !server && len(leaf.IPAddresses) == 0 {
			return nil, nil, errors.New("server certificate requires IP SANs")
		}
		pin := sha256.Sum256(leaf.Raw)
		roots.AddCert(leaf)
		pins = append(pins, pin)
		trusted[pin] = true
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || !trusted[sha256.Sum256(state.PeerCertificates[0].Raw)] {
				return errors.New("unexpected peer certificate")
			}
			return nil
		}}
	if server {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = roots
	} else {
		cfg.RootCAs = roots
	}
	return cfg, pins, nil
}

func checkLifetime(leaf *x509.Certificate, now time.Time) error {
	if now.Before(leaf.NotBefore) {
		return errors.New("certificate is not valid yet. Check the clocks on both endpoints")
	}
	if now.After(leaf.NotAfter) {
		return errors.New("certificate has expired. Renew the pairing before connecting")
	}
	return nil
}

// Readdress issues a replacement leaf for a managed gateway without
// changing its private key or extending the original pairing lifetime.
func Readdress(id string, addresses ...string) ([]byte, error) {
	pair, err := tls.LoadX509KeyPair(id+".pem", id+".key")
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	next := &x509.Certificate{SerialNumber: serial, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter,
		KeyUsage: leaf.KeyUsage, ExtKeyUsage: leaf.ExtKeyUsage}
	for _, address := range addresses {
		if address == "" {
			continue
		}
		ip, err := LiteralIP(address)
		if err != nil {
			return nil, err
		}
		next.IPAddresses = append(next.IPAddresses, net.IP(ip.AsSlice()))
	}
	der, err := x509.CreateCertificate(rand.Reader, next, next, leaf.PublicKey, pair.PrivateKey)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}
