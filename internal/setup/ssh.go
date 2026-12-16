package setup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Mergemat/continuity/internal/buildinfo"
)

//go:embed remote.sh
var installer string

var (
	releaseVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9]+([.-][A-Za-z0-9]+)*)?$`)
	digest         = regexp.MustCompile(`^[0-9a-f]{64}$`)
	deviceID       = regexp.MustCompile(`^mac-[a-f0-9]{16}$`)
)

func checkRelease() error {
	if !releaseVersion.MatchString(buildinfo.Version) ||
		!digest.MatchString(buildinfo.LinuxAMD64SHA256) || !digest.MatchString(buildinfo.LinuxARM64SHA256) ||
		!digest.MatchString(buildinfo.LinuxAMD64BinarySHA256) || !digest.MatchString(buildinfo.LinuxARM64BinarySHA256) {
		return errors.New("this build has no pinned Linux downloads. Use the macOS release from https://github.com/Mergemat/continuity/releases")
	}
	return nil
}

// Use fixed shell identifiers and strictly validated alphabets. Neither profile
// names, credentials, SSH targets nor user-supplied shell fragments enter sh.
func script(o options, cert []byte) (string, error) {
	if err := checkRelease(); err != nil {
		return "", err
	}
	if !deviceID.MatchString(o.device) || o.port < 1024 || o.port > 65535 {
		return "", errors.New("invalid device or port")
	}
	if o.address != "" {
		if _, err := gatewayIP(o.address); err != nil {
			return "", err
		}
	}
	if err := checkAlternate(o.address, o.alternate); err != nil {
		return "", err
	}
	if len(cert) > 12000 {
		return "", errors.New("device certificate too large")
	}
	local, err := verifyLeaf(cert, x509.ExtKeyUsageClientAuth, "")
	if err != nil || !bytes.Equal(cert, publicPEM(local)) {
		return "", errors.New("expected one valid public device certificate")
	}
	// The pin binds the primary address and full certificate, including
	// both IPs for dual-stack profiles. Keep the original wire format.
	var pin string
	if o.previous.IsValid() && (o.pinned == nil || o.previous.Addr().String() != o.address || int(o.previous.Port()) != o.port) {
		return "", errors.New("retry requires the original gateway address and certificate")
	}
	if o.upgrade && (buildinfo.Version != upgradeRelease || o.pinned == nil || o.address == "") {
		return "", errors.New("gateway upgrade requires a supported release and an existing pairing")
	}
	if o.pinned != nil {
		gateway, err := verifyLeaf(publicPEM(o.pinned), x509.ExtKeyUsageServerAuth, o.address)
		if err != nil || !o.matchesGateway(gateway) || bytes.Equal(gateway.RawSubjectPublicKeyInfo, local.RawSubjectPublicKeyInfo) {
			return "", errors.New("gateway address or certificate differs from the existing pairing")
		}
		ip := o.address
		if ip == "" {
			ip = gateway.IPAddresses[0].String()
		}
		pin = fmt.Sprintf("%x", sha256.Sum256(append([]byte(ip+"\n"), publicPEM(o.pinned)...)))
	}
	data := base64.StdEncoding.EncodeToString(cert)
	return fmt.Sprintf("version='%s'\nsha_amd64='%s'\nsha_arm64='%s'\nbin_amd64='%s'\nbin_arm64='%s'\n"+
		"port='%d'\naddress='%s'\nalternate='%s'\ndevice_cert='%s'\ndevice='%s'\nall_ports='%t'\nclient_time='%d'\ngateway_pin='%s'\nupgrade_gateway='%t'\n",
		buildinfo.Version, buildinfo.LinuxAMD64SHA256, buildinfo.LinuxARM64SHA256,
		buildinfo.LinuxAMD64BinarySHA256, buildinfo.LinuxARM64BinarySHA256,
		o.port, o.address, o.alternate, data, o.device, o.allPorts, time.Now().Unix(), pin, o.upgrade) + installer, nil
}

type endpoint struct {
	ip  string
	pem []byte
}

func readEndpoint(o options, b []byte) (endpoint, error) {
	invalid := errors.New("the server did not return a valid pairing receipt. Check SSH access and the gateway service before retrying")
	fields := strings.Fields(strings.TrimSpace(string(b)))
	if len(fields) != 4 || fields[0] != "CONTINUITY_READY" || fields[2] != strconv.Itoa(o.port) {
		return endpoint{}, invalid
	}
	ip, err := gatewayIP(fields[1])
	if err != nil {
		return endpoint{}, invalid
	}
	if o.address != "" && ip.String() != o.address {
		return endpoint{}, errors.New("gateway address does not match --address")
	}
	cert, err := base64.StdEncoding.Strict().DecodeString(fields[3])
	if err != nil || len(cert) == 0 || len(cert) > 12000 {
		return endpoint{}, invalid
	}
	gateway, err := verifyLeaf(cert, x509.ExtKeyUsageServerAuth, ip.String())
	if err != nil || !o.matchesGateway(gateway) {
		return endpoint{}, invalid
	}
	if o.pinned != nil && !bytes.Equal(publicPEM(o.pinned), cert) {
		return endpoint{}, errors.New("gateway receipt does not match the existing pairing")
	}
	return endpoint{ip.String(), cert}, nil
}

// Bound memory even when the peer writes unrelated login output.
type receiptBuffer struct {
	data     bytes.Buffer
	overflow bool
}

func (b *receiptBuffer) Write(p []byte) (int, error) {
	if b.overflow || b.data.Len()+len(p) > 24<<10 {
		b.overflow = true
		return len(p), nil
	}
	return b.data.Write(p)
}

func sshArgs(o options) []string {
	args := []string{"-T", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3"}
	if o.app {
		// The app must never accept a new host key or read an SSH password.
		// Use the interactive terminal flow for those operations.
		args = append(args, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes")
	} else if o.upgrade || o.pinned != nil {
		args = append(args, "-o", "StrictHostKeyChecking=yes")
	}
	if o.sshPort != 0 {
		args = append(args, "-p", strconv.Itoa(o.sshPort))
	}
	return append(args, "--", o.target, "sh", "-s")
}

func provision(ctx context.Context, o options, public []byte, out io.Writer) (endpoint, error) {
	body, err := script(o, public)
	if err != nil {
		return endpoint{}, err
	}
	transfer, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(transfer, "/usr/bin/ssh", sshArgs(o)...)
	cmd.Stdin = strings.NewReader(body)
	var receipt receiptBuffer
	cmd.Stdout = &receipt
	cmd.Stderr = out
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		if transfer.Err() != nil {
			return endpoint{}, fmt.Errorf("SSH setup interrupted. Check the gateway before retrying: %w", transfer.Err())
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 255 {
			return endpoint{}, errSSH
		}
		return endpoint{}, errGateway
	}
	if receipt.overflow {
		return endpoint{}, errors.New("unexpected SSH output. Check login scripts on the VPS")
	}
	return readEndpoint(o, receipt.data.Bytes())
}
