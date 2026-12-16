package setup

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
	"golang.org/x/sys/unix"
)

var localDeviceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$`)

// PrepareDevice returns only the canonical public certificate. A failed
// provisioning attempt can be retried with the same local identity.
func PrepareDevice(configDir, device string) ([]byte, error) {
	public, _, err := prepareDevice(configDir, device)
	return public, err
}

// The administrator prompt may take time. Recheck that a first setup
// has not become a retry of a saved profile while it was open.
func firstPairing(dir string, o *options) ([]byte, error) {
	if o.previous.IsValid() {
		return nil, errors.New("saved profile requires its original pairing")
	}
	cfg, err := readCelare(dir)
	if err != nil {
		return nil, err
	}
	if cfg != nil {
		addr, err := cfg.profile(o.name, o.device, o.profileQuery())
		if err != nil {
			return nil, err
		}
		if addr.IsValid() {
			return nil, errors.New("profile appeared during setup. Retry to check its original pairing")
		}
	}
	pub, pin, err := prepareDevice(dir, o.device)
	if err != nil {
		return nil, err
	}
	if pin != nil && !o.matchesGateway(pin) {
		return nil, errors.New("gateway addresses differ from the existing pairing")
	}
	o.pinned = pin
	return pub, nil
}

// Read both public identities under the same lock. Only a previously
// verified pin can authorize a retry against a compatible older gateway.
func prepareDevice(configDir, device string) ([]byte, *x509.Certificate, error) {
	dir, err := openDeviceDir(configDir, device, true)
	if err != nil {
		return nil, nil, err
	}
	defer unix.Close(dir)
	local, pinned, err := devicePins(dir, true)
	if err != nil {
		return nil, nil, err
	}
	return publicPEM(local), pinned, nil
}

// SaveGateway pins the verified gateway for this device. Reconfiguration
// may confirm a pin but must never silently replace it.
func SaveGateway(configDir, device, ip string, certPEM []byte) error {
	_, err := savePairing(configDir, device, ip, certPEM)
	return err
}

// Report the earlier deadline for the pair verified under the directory
// lock. A retry can succeed with very little time left on either certificate.
func savePairing(configDir, device, ip string, certPEM []byte) (time.Time, error) {
	addr, err := identity.LiteralIP(ip)
	if err != nil {
		return time.Time{}, err
	}
	gateway, err := verifyLeaf(certPEM, x509.ExtKeyUsageServerAuth, addr.String())
	if err != nil {
		return time.Time{}, fmt.Errorf("gateway certificate: %w", err)
	}
	dir, err := openDeviceDir(configDir, device, false)
	if err != nil {
		return time.Time{}, err
	}
	defer unix.Close(dir)
	local, pinned, err := devicePins(dir, false)
	if err != nil {
		return time.Time{}, err
	}
	if bytes.Equal(gateway.RawSubjectPublicKeyInfo, local.RawSubjectPublicKeyInfo) {
		return time.Time{}, errors.New("gateway and device must have different keys")
	}
	if pinned != nil {
		if !gateway.Equal(pinned) {
			return time.Time{}, errors.New("gateway certificate changed, refusing to replace the existing pin")
		}
	} else if err := installPEM(dir, "gateway.pem", publicPEM(gateway)); err != nil {
		return time.Time{}, err
	}
	if local.NotAfter.Before(gateway.NotAfter) {
		return local.NotAfter.UTC(), nil
	}
	return gateway.NotAfter.UTC(), nil
}

// A managed pin must cover exactly the requested IPs, even after an
// interrupted setup that wrote the pin before saving the profile.
func (o options) matchesGateway(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	if o.alternate == "" {
		return len(cert.IPAddresses) == 1 && (o.address == "" || cert.VerifyHostname(o.address) == nil)
	}
	if len(cert.IPAddresses) != 2 || len(cert.DNSNames)+len(cert.EmailAddresses)+len(cert.URIs) != 0 ||
		checkAlternate(o.address, o.alternate) != nil {
		return false
	}
	a, _ := netip.AddrFromSlice(cert.IPAddresses[0])
	b, _ := netip.AddrFromSlice(cert.IPAddresses[1])
	return a.String() == o.address && b.String() == o.alternate || b.String() == o.address && a.String() == o.alternate
}

func publicPEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

// Each peer is trusted directly as a leaf, just as in identity.Load.
// Reject extra PEM blocks and preambles before anything can go to SSH.
func verifyLeaf(raw []byte, usage x509.ExtKeyUsage, ip string) (*x509.Certificate, error) {
	raw = bytes.TrimSpace(raw)
	block, rest := pem.Decode(raw)
	if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) || bytes.Count(raw, []byte("-----BEGIN ")) != 1 ||
		block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected a single public certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	if leaf.IsCA || leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, errors.New("expected a TLS leaf certificate")
	}
	// Managed leaves are self-issued. A directly trusted leaf can
	// otherwise pass path validation even with a damaged signature.
	if !bytes.Equal(leaf.RawIssuer, leaf.RawSubject) || leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
		return nil, errors.New("expected an intact self-signed pairing certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: ip, KeyUsages: []x509.ExtKeyUsage{usage}})
	return leaf, err
}

var errPairingExpired = errors.New("pairing certificate has expired. Check the clocks on the Mac and gateway. Setup and upgrades cannot renew certificates. See https://github.com/Mergemat/continuity/blob/main/INSTALL.md#maintenance-and-removal")

// Classify only an expired local pin. X.509 uses the same reason when
// the certificate is not yet valid. Never interpret arbitrary error text.
func savedCertificateError(err error) error {
	if invalid, ok := errors.AsType[x509.CertificateInvalidError](err); ok && invalid.Reason == x509.Expired && invalid.Cert != nil && time.Now().After(invalid.Cert.NotAfter) {
		return errPairingExpired
	}
	return err
}

func devicePins(dir int, create bool) (local, pinned *x509.Certificate, err error) {
	key, err := readPEM(dir, "device.key")
	if err != nil {
		return nil, nil, err
	}
	cert, err := readPEM(dir, "device.pem")
	if err != nil {
		return nil, nil, err
	}
	gateway, err := readPEM(dir, "gateway.pem")
	if err != nil {
		return nil, nil, err
	}
	if key == nil && cert == nil && gateway == nil && create {
		pub, priv, err := identity.NewPair("127.0.0.1,::1", 90)
		if err != nil {
			return nil, nil, err
		}
		cert, key = pem.EncodeToMemory(pub), pem.EncodeToMemory(priv)
		if err := installPEM(dir, "device.key", key); err != nil {
			return nil, nil, err
		}
		if err := installPEM(dir, "device.pem", cert); err != nil {
			// This invocation installed the key exclusively while holding
			// the directory lock. Do not leave a half-created identity.
			return nil, nil, errors.Join(err, unix.Unlinkat(dir, "device.key", 0))
		}
	}
	if cert == nil || key == nil {
		return nil, nil, errors.New("missing or incomplete device identity, expected device.pem and device.key")
	}
	local, err = verifyLeaf(cert, x509.ExtKeyUsageClientAuth, "")
	if err != nil {
		return nil, nil, fmt.Errorf("device.pem: %w", savedCertificateError(err))
	}
	if _, err = tls.X509KeyPair(cert, key); err != nil {
		return nil, nil, fmt.Errorf("device identity: %w", err)
	}
	if gateway != nil {
		pinned, err = verifyLeaf(gateway, x509.ExtKeyUsageServerAuth, "")
		if err != nil {
			return nil, nil, fmt.Errorf("gateway.pem: %w", savedCertificateError(err))
		}
		if len(pinned.IPAddresses) == 0 || bytes.Equal(local.RawSubjectPublicKeyInfo, pinned.RawSubjectPublicKeyInfo) {
			return nil, nil, errors.New("expected a distinct gateway certificate with an IP address")
		}
	}
	return local, pinned, nil
}

// Anchor all operations to directory descriptors. Every managed component
// is opened without following symlinks, including the config directory.
func openDeviceDir(configDir, device string, create bool) (int, error) {
	if !localDeviceName.MatchString(device) || configDir == "" {
		return -1, errors.New("invalid device name or configuration directory")
	}
	configDir = filepath.Clean(configDir)
	if create {
		if err := os.MkdirAll(configDir, 0700); err != nil {
			return -1, err
		}
	}
	dir := unix.AT_FDCWD
	for i, name := range []string{configDir, "continuity", device} {
		if create && i > 0 {
			if err := unix.Mkdirat(dir, name, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
				unix.Close(dir)
				return -1, fmt.Errorf("create directory %s: %w", name, err)
			}
		}
		fd, err := unix.Openat(dir, name, unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_RDONLY, 0)
		if i > 0 {
			unix.Close(dir)
		}
		if err != nil {
			return -1, fmt.Errorf("open directory %s: %w", name, err)
		}
		dir = fd
		var st unix.Stat_t
		if err := unix.Fstat(dir, &st); err != nil {
			unix.Close(dir)
			return -1, err
		}
		if int(st.Uid) != os.Geteuid() || st.Mode&0022 != 0 || i == 2 && st.Mode&07777 != 0700 {
			unix.Close(dir)
			return -1, fmt.Errorf("unsafe directory %s, use owner-only permissions (0700)", name)
		}
	}
	// Serialize concurrent setup attempts only during local file operations.
	// Closing the descriptor releases the lock before any SSH work.
	if err := unix.Flock(dir, unix.LOCK_EX); err != nil {
		unix.Close(dir)
		return -1, fmt.Errorf("lock device directory: %w", err)
	}
	return dir, nil
}

func readPEM(dir int, name string) ([]byte, error) {
	fd, err := unix.Openat(dir, name, unix.O_CLOEXEC|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || int(st.Uid) != os.Geteuid() || st.Mode&0022 != 0 ||
		name == "device.key" && st.Mode&07777 != 0600 {
		return nil, fmt.Errorf("unsafe %s, expected a regular file owned by this user (0600)", name)
	}
	const maxSize = 64 << 10
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > maxSize {
		return nil, fmt.Errorf("invalid size for %s", name)
	}
	return data, nil
}

// A hard link publishes the complete file atomically and fails if another
// writer already installed a file at the destination.
func installPEM(dir int, name string, data []byte) error {
	tmp := "." + name + "-" + rand.Text()
	fd, err := unix.Openat(dir, tmp, unix.O_CLOEXEC|unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(dir, tmp, 0)
	f := os.NewFile(uintptr(fd), tmp)
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := unix.Linkat(dir, tmp, dir, name, 0); err != nil {
		return fmt.Errorf("install %s without overwriting: %w", name, err)
	}
	return nil
}
