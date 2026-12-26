package setup

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"

	"github.com/Mergemat/continuity/internal/identity"
)

// Editor keeps the configuration snapshot in Celare. VerifySave tests the
// candidate in isolation and returns a guarded undo for a rejected commit.
type Editor struct {
	Dir        string
	VerifySave func(ctx context.Context, name, link string, fullTunnel bool, recheck func() error) (undo func() error, err error)
}

// These fields are the entire server-side edit surface. The old device,
// layout, grant and pin are checked independently using the original request.
type gatewayEdit struct {
	Address, Alternate string
	Port               int
	AllPorts           bool
	CoverDest          *string
}

func (o options) edited(profile savedProfile, old options) (options, *gatewayEdit, error) {
	p := profile.Node.Packet
	if !p.Flow {
		return o, nil, errors.New("upgrade this profile to Flow before editing it")
	}
	o.device, o.address, o.servicePort = old.device, old.address, old.servicePort
	if o.newAddress != "" {
		o.address = o.newAddress
	}
	if !o.set["port"] {
		o.port = old.port
	}
	if !o.set["alternate"] {
		o.alternate = old.alternate
	}
	if o.alternate == "none" {
		o.alternate = ""
	}
	if !o.set["prefer"] && o.alternate != "" {
		o.prefer = p.Prefer
	}
	if !o.set["dns"] {
		o.dns = p.DNS
	}
	if !o.set["full-tunnel"] {
		o.fullTunnel = profile.FullTunnel
	}
	if !o.set["all-ports"] {
		o.allPorts = old.allPorts
	}
	if err := o.validateNetwork(); err != nil {
		return o, nil, err
	}
	edit := &gatewayEdit{Address: o.address, Alternate: o.alternate, Port: o.port, AllPorts: o.allPorts}
	if o.set["cover"] {
		dest := o.coverDest()
		edit.CoverDest = &dest
	} else {
		o.cover = p.CoverSNI
		o.unknownCoverPort = p.CoverSNI != "" && p.CoverPort == 0
		if p.CoverPort != 0 {
			o.cover = net.JoinHostPort(o.cover, strconv.Itoa(p.CoverPort))
		}
	}
	if o.port == old.port && o.address == old.address && o.alternate == old.alternate && o.allPorts == old.allPorts && edit.CoverDest == nil {
		return o, nil, nil
	}
	if o.servicePort == 0 {
		o.servicePort = old.port
	}
	return o, edit, nil
}

// A new address may need a new certificate. Never silently accept a key
// rotation or a longer validity period during a settings edit.
func checkReissue(pin, next []byte, address, alternate string) error {
	if _, err := certificate(next, address, alternate); err != nil {
		return err
	}
	a, _ := pem.Decode(pin)
	b, _ := pem.Decode(next)
	if a == nil || b == nil {
		return savedMismatch
	}
	old, err := x509.ParseCertificate(a.Bytes)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil || !bytes.Equal(old.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) ||
		!old.NotAfter.Equal(leaf.NotAfter) || !old.NotBefore.Equal(leaf.NotBefore) ||
		old.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
		return savedMismatch
	}
	return nil
}

func replacePin(path string, from, to []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".pin-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(to)
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, from) {
		return savedMismatch
	}
	return os.Rename(file.Name(), path)
}

// Check endpoint assignments on the gateway when changing a dual-stack pair.
func assignedPair(primary, alternate string) error {
	if alternate == "" {
		return nil
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	found := map[netip.Addr]bool{}
	for _, a := range addresses {
		if prefix, e := netip.ParsePrefix(a.String()); e == nil {
			found[prefix.Addr()] = true
		}
	}
	if !found[netip.MustParseAddr(primary)] || !found[netip.MustParseAddr(alternate)] {
		return errors.New("both IPs must be assigned to this VPS")
	}
	return nil
}

func (e gatewayEdit) valid() bool {
	_, err := gatewayIP(e.Address)
	return err == nil && e.Port >= 1024 && e.Port <= 65535 && checkAlternate(e.Address, e.Alternate) == nil &&
		(e.CoverDest == nil || validateCover(*e.CoverDest) == nil)
}

func (i installation) editPin(r request) ([]byte, error) {
	e := r.Edit
	if e == nil || e.Address == r.Address && e.Alternate == r.Alternate {
		return nil, nil
	}
	if err := assignedPair(e.Address, e.Alternate); err != nil {
		return nil, err
	}
	if _, err := certificate(r.Pin, e.Address, e.Alternate); err == nil {
		return nil, nil
	}
	return identity.Readdress(filepath.Join(filepath.Dir(i.config), "gateway"), e.Address, e.Alternate)
}

func listenFor(address, alternate string, port int) string {
	host := "0.0.0.0"
	if ip, _ := netip.ParseAddr(address); ip.Is6() || alternate != "" {
		host = "::"
	}
	return net.JoinHostPort(host, fmt.Sprint(port))
}
