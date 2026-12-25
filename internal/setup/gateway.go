package setup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/relay"
)

// Provision runs inside the uploaded Linux binary. The request contains
// public material only. Each port owns one independent systemd service.
func Provision(ctx context.Context, arg string) error {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return gatewayFailed
	}
	raw, err := base64.StdEncoding.DecodeString(arg)
	var r request
	if err != nil || len(raw) > 16384 || json.Unmarshal(raw, &r) != nil {
		return gatewayFailed
	}
	if r.Address == "" {
		fields := strings.Fields(os.Getenv("SSH_CONNECTION"))
		if len(fields) != 4 {
			return gatewayFailed
		}
		r.Address = fields[2]
	}
	ctl := func(args ...string) error {
		cmd := exec.CommandContext(ctx, "systemctl", args...)
		cmd.Stderr = os.Stderr
		return cmd.Run()
	}
	version, err := exec.CommandContext(ctx, "systemctl", "show", "--property=Version", "--value").Output()
	var major int
	if _, scan := fmt.Sscanf(string(version), "%d", &major); err != nil || scan != nil || major < 247 {
		return errors.New("the VPS needs systemd 247 or newer")
	}
	if r.Upgrade {
		return r.serveUpdate(ctx, os.Stdin, os.Stdout)
	}
	reply, err := r.install("/opt", "/etc/systemd/system", ctl)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(reply)
}

const service = `[Unit]
Description=Continuity Flow
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
DynamicUser=yes
LoadCredential=gateway.pem:%[1]s/gateway.pem
LoadCredential=gateway.key:%[1]s/gateway.key
LoadCredential=device.pem:%[1]s/device.pem
LoadCredential=server.json:%[1]s/server.json
WorkingDirectory=%%d
ExecStart=%[1]s/continuity serve server.json
Restart=on-failure
RestartSec=5s
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
`

func (r request) install(base, units string, ctl func(...string) error) (response, error) {
	var result response
	ip, err := gatewayIP(r.Address)
	if err != nil || r.Port < 1024 || r.Port > 65535 || checkAlternate(r.Address, r.Alternate) != nil {
		return result, gatewayFailed
	}
	if _, err = certificate(r.Device); err != nil {
		return result, err
	}
	ips := r.Address
	if r.Alternate != "" {
		addresses, err := net.InterfaceAddrs()
		if err != nil {
			return result, err
		}
		found := map[string]bool{}
		for _, a := range addresses {
			addr, _, _ := strings.Cut(a.String(), "/")
			found[addr] = true
		}
		if !found[r.Address] || !found[r.Alternate] {
			return result, errors.New("both IPs must be assigned to this VPS")
		}
		ips += "," + r.Alternate
	}
	port := strconv.Itoa(r.Port)
	host := "0.0.0.0"
	if ip.Is6() || r.Alternate != "" {
		host = "::"
	}
	grant := relay.Device{Certificate: "device.pem", UDP: true}
	if r.AllPorts {
		grant.TCPPorts = "1-52,54-65535"
		grant.UDPPorts = grant.TCPPorts
	}
	cfg := relay.ServerConfig{Identity: "gateway", Listen: net.JoinHostPort(host, port), CoverDest: r.CoverDest, Devices: []relay.Device{grant}, Datagrams: true}
	config, err := json.Marshal(cfg)
	if err != nil {
		return result, err
	}
	lock, err := lockDir(base)
	if err != nil {
		return result, err
	}
	defer lock.Close()
	name := "continuity-flow-" + port
	dir := filepath.Join(base, name)
	unit := filepath.Join(units, name+".service")
	body := []byte(fmt.Sprintf(service, dir))
	binary := filepath.Join(dir, "continuity")
	src, err := os.Executable()
	if err != nil {
		return result, err
	}
	want, err := fileDigest(src)
	if err != nil {
		return result, err
	}
	_, err = os.Lstat(dir)
	fresh := errors.Is(err, os.ErrNotExist)
	if fresh {
		if len(r.Pin) > 0 {
			return result, errors.New("the pinned gateway is missing")
		}
		if _, err = os.Lstat(unit); !errors.Is(err, os.ErrNotExist) {
			return result, ErrPortTaken
		}
		if err = available(cfg.Listen); err != nil {
			return result, ErrPortTaken
		}
		tmp, err := os.MkdirTemp(base, ".flow-*")
		if err != nil {
			return result, err
		}
		defer os.RemoveAll(tmp)
		if err = identity.Write(filepath.Join(tmp, "gateway"), ips, io.Discard); err != nil {
			return result, err
		}
		for k, v := range map[string][]byte{"device.pem": r.Device, "server.json": config} {
			if err = os.WriteFile(filepath.Join(tmp, k), v, 0600); err != nil {
				return result, err
			}
		}
		if _, _, err = identity.Load(filepath.Join(tmp, "gateway"), []string{filepath.Join(tmp, "device.pem")}, true); err != nil {
			return result, err
		}
		if err = copyExecutable(src, filepath.Join(tmp, "continuity")); err != nil {
			return result, err
		}
		if err = os.Chmod(tmp, 0755); err != nil {
			return result, err
		}
		if err = os.Rename(tmp, dir); err != nil {
			return result, err
		}
	} else {
		st, err := os.Lstat(dir)
		if err != nil || !st.IsDir() || st.Mode().Perm() != 0755 || !matchesCore(binary, want) {
			return result, ErrPortTaken
		}
		for k, v := range map[string][]byte{"device.pem": r.Device, "server.json": config} {
			got, err := os.ReadFile(filepath.Join(dir, k))
			if err != nil || !bytes.Equal(got, v) {
				return result, ErrPortTaken
			}
		}
	}
	cert, err := os.ReadFile(filepath.Join(dir, "gateway.pem"))
	if err != nil {
		return result, err
	}
	if _, err = certificate(cert, r.Address, r.Alternate); err != nil || len(r.Pin) > 0 && !bytes.Equal(r.Pin, cert) {
		return result, ErrPortTaken
	}
	if _, _, err = identity.Load(filepath.Join(dir, "gateway"), []string{filepath.Join(dir, "device.pem")}, true); err != nil {
		return result, err
	}
	// A disconnect can leave a complete directory before the unit is linked.
	// Finish only the exact same pairing, never overwrite an existing unit.
	content, err := os.ReadFile(unit)
	if errors.Is(err, os.ErrNotExist) {
		f, err := os.CreateTemp(units, ".flow-*")
		if err != nil {
			return result, err
		}
		defer os.Remove(f.Name())
		_, err = f.Write(body)
		if err = errors.Join(err, f.Chmod(0644), f.Close()); err != nil {
			return result, err
		}
		if err = os.Link(f.Name(), unit); err != nil {
			return result, err
		}
	} else if err != nil || !bytes.Equal(content, body) {
		return result, ErrPortTaken
	}
	if err = ctl("daemon-reload"); err != nil {
		return result, err
	}
	if err = ctl("enable", "--now", name+".service"); err != nil {
		return result, err
	}
	time.Sleep(300 * time.Millisecond)
	if err = ctl("is-active", "--quiet", name+".service"); err != nil {
		return result, err
	}
	return response{Address: r.Address, Gateway: cert}, nil
}

func copyExecutable(src, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, f)
	return errors.Join(err, out.Chmod(0755), out.Close())
}

func available(listen string) error {
	tcp, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp", listen)
	if err != nil {
		return err
	}
	return udp.Close()
}

func fileDigest(file string) ([sha256.Size]byte, error) {
	var result [sha256.Size]byte
	f, err := os.Open(file)
	if err != nil {
		return result, err
	}
	defer f.Close()
	hash := sha256.New()
	if _, err = io.Copy(hash, f); err != nil {
		return result, err
	}
	copy(result[:], hash.Sum(nil))
	return result, nil
}

func matchesCore(path string, want [sha256.Size]byte) bool {
	got, err := fileDigest(path)
	return err == nil && got == want
}

func safeRootFile(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid|0022) == 0
}
