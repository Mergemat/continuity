// Package setup pairs a Mac and one Linux Flow service over authenticated SSH.
package setup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Mergemat/continuity/internal/buildinfo"
	"github.com/Mergemat/continuity/internal/identity"
)

type failure struct{ code, message string }

func (e failure) Error() string { return e.message }

var (
	profileTaken  = failure{"profile_taken", "choose another profile name or use the original gateway settings"}
	expired       = failure{"pairing_expired", "the pairing has expired"}
	gatewayFailed = failure{"gateway_failed", "check root SSH access and systemd on the VPS"}
	ErrPortTaken  = failure{"port_taken", "this gateway port is in use or belongs to another pairing. Choose a different port"}
	configInvalid = failure{"config_invalid", "check your settings with celare config check"}
	probeFailed   = failure{"probe_failed", "profile saved. Check the VPS firewall and test the profile in Celare"}
)

type request struct {
	Address, Alternate, CoverDest string
	Port                          int
	AllPorts                      bool
	Device                        []byte
	Pin                           []byte
	Upgrade, Check                bool
	ServicePort                   int
	Edit                          *gatewayEdit
	DeviceID                      string
}
type response struct {
	Address string
	Gateway []byte
}

// Only stable status codes cross the app boundary. SSH, paths, certificates
// and CLI diagnostics stay out of the app's output.
func Run(ctx context.Context, args []string) error {
	return RunWithEditor(ctx, args, nil)
}

func RunWithEditor(ctx context.Context, args []string, editor *Editor) error {
	o, err := parseArgs(args, editor)
	if errors.Is(err, flag.ErrHelp) {
		if editor != nil {
			fmt.Println("celare continuity edit SSH_HOST --name NAME [--address IP] [settings] [--yes]\nOnly supplied settings change. Use --alternate none to remove the second IP, --all-ports=false for web only or --full-tunnel=false for My rules.")
		} else {
			fmt.Println("continuity setup HOST [--name NAME] [settings] [--yes]\ncontinuity setup HOST --name NAME --upgrade-gateway [--check] [--yes]")
		}
		fmt.Println(`Settings:
  --port PORT           Gateway TCP and UDP port (1024–65535, default 8444)
  --alternate IP        Second public IP on the same VPS
  --prefer FAMILY       auto (primary first), ipv4 or ipv6 with fallback
  --cover HOST[:PORT]   Cover domain and port, or default (www.apple.com:443)
  --all-ports           All public destination ports except 53 (default web only)
  --full-tunnel         Skip global rules, including blocks
  --dns URL             Public https://IP/dns-query or default (My rules inherits global DNS)
Use the VPS IP or a root SSH alias. Gateway changes may restart the service.`)
		return nil
	}
	if err != nil {
		if o.app {
			var f failure
			if errors.As(err, &f) {
				fmt.Printf("[error:%s]\n", f.code)
			}
		}
		return err
	}
	if runtime.GOOS != "darwin" || os.Geteuid() == 0 {
		return errors.New("run setup as your regular Mac user")
	}
	if !o.yes && !o.check {
		if editor != nil {
			fmt.Printf("Edit %q on %s and test HTTPS? Gateway changes may restart the service. [y/N] ", o.name, o.target)
		} else if o.upgrade {
			fmt.Printf("Update %q on %s to Flow? This may restart the gateway. [y/N] ", o.name, o.target)
		} else {
			fmt.Printf("Install Flow on %s (port %d) and save %q in Celare? [y/N] ", o.target, o.port, o.name)
		}
		var confirm string
		if _, err := fmt.Scanln(&confirm); err != nil || !strings.EqualFold(confirm, "y") {
			return errors.New("cancelled")
		}
	}
	step := func(i int, s string) {
		fmt.Printf("[%d/4]", i)
		if !o.app {
			fmt.Print(" ", s)
		}
		fmt.Println()
	}
	err = o.pair(ctx, step)
	if err == nil {
		if o.app {
			fmt.Println("[ready]")
		} else if !o.check {
			fmt.Printf("Ready. Select %q in Celare to connect.\n", o.name)
		}
		return nil
	}
	if !o.app {
		return err
	}
	var f failure
	if !errors.As(err, &f) {
		f.code = "setup_failed"
		if editor != nil {
			f.code = "edit_failed"
		}
	}
	fmt.Printf("[error:%s]\n", f.code)
	return errors.New("setup did not finish")
}

func (o options) pair(ctx context.Context, step func(int, string)) error {
	step(1, "Preparing this Mac")
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return err
	}
	binDir := filepath.Dir(exe)
	gateways := filepath.Join(binDir, "continuity-gateways.tar.gz")
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	cli := celare{binary: filepath.Join(binDir, "celare"), dir: filepath.Join(home, ".config", "celare")}
	if filepath.Base(exe) == "celare" {
		cli.binary = exe
	} else if !o.app {
		if _, err := os.Stat(cli.binary); errors.Is(err, os.ErrNotExist) {
			cli.binary, err = exec.LookPath("celare")
			if err != nil {
				return errors.New("install Celare or run Set up Continuity in Celare")
			}
		}
	}
	parent := filepath.Join(cli.dir, "continuity")
	if !o.upgrade && o.editor == nil {
		if err := os.MkdirAll(parent, 0700); err != nil {
			return err
		}
	}
	if err := safeDir(cli.dir, 0022); err != nil {
		return err
	}
	if err := safeDir(parent, 0022); err != nil {
		return err
	}
	lock, err := lockDir(parent)
	if err != nil {
		return err
	}
	defer lock.Close()
	if o.upgrade || o.editor != nil {
		if o.editor != nil && filepath.Clean(o.editor.Dir) != cli.dir {
			return errors.New("edit requires the standard Celare configuration directory")
		}
		return o.update(ctx, cli, gateways, step)
	}
	saved, err := cli.profile(ctx, o)
	if err != nil {
		return err
	}
	dir := filepath.Join(parent, o.device)
	req, err := o.deviceRequest(dir, saved != "")
	if err != nil {
		return err
	}
	step(2, "Installing the Flow gateway over SSH")
	reply, err := o.send(ctx, gateways, req)
	if err != nil {
		return err
	}
	step(3, "Verifying the gateway and saving the profile")
	if saved != "" && saved != reply.Address {
		return profileTaken
	}
	if err := accept(dir, req, reply); err != nil {
		return err
	}
	if saved == "" {
		if err := cli.add(ctx, o, reply.Address); err != nil {
			return err
		}
	}
	if got, err := cli.profile(ctx, o); err != nil {
		return err
	} else if got != reply.Address {
		return profileTaken
	}
	step(4, "Testing the saved profile")
	return cli.test(ctx, o.name)
}

func safeDir(path string, forbidden os.FileMode) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode().Perm()&forbidden != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("pairing directory must be private")
	}
	return nil
}

func lockDir(dir string) (*os.File, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, errors.New("another pairing is running")
	}
	return f, nil
}

// Decode and re-encode only a single public certificate. Never forward raw
// file contents, even if a key has been pasted into a certificate file.
func certificate(data []byte, hosts ...string) ([]byte, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) > 0 || len(block.Headers) > 0 || !bytes.Equal(data, pem.EncodeToMemory(block)) {
		return nil, errors.New("invalid public certificate")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	if time.Now().After(c.NotAfter) {
		return nil, expired
	}
	if time.Now().Before(c.NotBefore) || c.IsCA {
		return nil, errors.New("invalid pairing certificate or clock")
	}
	for _, h := range hosts {
		if h != "" && c.VerifyHostname(h) != nil {
			return nil, errors.New("gateway address does not match certificate")
		}
	}
	return pem.EncodeToMemory(block), nil
}

func (o options) deviceRequest(dir string, saved bool) (request, error) {
	r := request{Address: o.address, Alternate: o.alternate, CoverDest: o.coverDest(), Port: o.port, AllPorts: o.allPorts}
	if err := safeDir(dir, 0077); errors.Is(err, os.ErrNotExist) && !saved {
		tmp, err := os.MkdirTemp(filepath.Dir(dir), ".pair-*")
		if err != nil {
			return r, err
		}
		defer os.RemoveAll(tmp)
		if err := identity.Write(filepath.Join(tmp, "device"), "127.0.0.1", io.Discard); err != nil {
			return r, err
		}
		if err := os.Rename(tmp, dir); err != nil {
			return r, err
		}
	} else if err != nil {
		return r, err
	}
	id := filepath.Join(dir, "device")
	for _, file := range []string{id + ".pem", id + ".key", filepath.Join(dir, "gateway.pem")} {
		info, err := os.Lstat(file)
		if errors.Is(err, os.ErrNotExist) && file == filepath.Join(dir, "gateway.pem") && !saved {
			continue
		}
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 16384 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Sys().(*syscall.Stat_t).Nlink != 1 {
			return r, errors.New("check the saved pairing files and permissions")
		}
	}
	pair, err := tls.LoadX509KeyPair(id+".pem", id+".key")
	if err != nil {
		return r, err
	}
	r.Device, err = certificate(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))
	if err != nil {
		return r, err
	}
	data, err := os.ReadFile(filepath.Join(dir, "gateway.pem"))
	if errors.Is(err, os.ErrNotExist) && !saved {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	r.Pin, err = certificate(data, r.Address, r.Alternate)
	return r, err
}

func accept(dir string, req request, r response) error {
	if _, err := gatewayIP(r.Address); err != nil || req.Address != "" && r.Address != req.Address {
		return gatewayFailed
	}
	cert, err := certificate(r.Gateway, r.Address, req.Alternate)
	if err != nil {
		return err
	}
	file := filepath.Join(dir, "gateway.pem")
	if len(req.Pin) > 0 {
		if !bytes.Equal(req.Pin, cert) {
			return gatewayFailed
		}
	} else {
		// Validate the complete pair before committing the pin.
		f, err := os.CreateTemp(dir, ".gateway-*")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		_, err = f.Write(cert)
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
		if _, _, err = identity.Load(filepath.Join(dir, "device"), []string{f.Name()}, false); err != nil {
			return err
		}
		if err = os.Link(f.Name(), file); err != nil {
			return err
		}
	}
	return nil
}

// The only variable shell argument is base64. No remote download or
// package manager is required. The SSH client owns host trust and login.
const bootstrap = `set -eu
umask 077
test "$(id -u)" = 0
case "$(uname -m)" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) exit 2;; esac
dir=$(mktemp -d /opt/.flow-XXXXXXXX)
trap 'rm -rf "$dir"' EXIT
head -c %d > "$dir/bundle"
tar -xzf "$dir/bundle" -C "$dir"
"$dir/continuity-$arch" provision `

func (o options) ssh(ctx context.Context, archive string, r request) (*exec.Cmd, []byte, error) {
	data, err := os.ReadFile(archive)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != buildinfo.GatewaysSHA256 {
		return nil, nil, errors.New("restore the matching gateway archive from the Mac release")
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, nil, err
	}
	args := []string{"-T", "-oConnectTimeout=15", "-oClearAllForwardings=yes", "-oForwardAgent=no"}
	if o.app {
		args = append(args, "-oBatchMode=yes", "-oStrictHostKeyChecking=yes")
	}
	args = append(args, "--", o.target, fmt.Sprintf(bootstrap, len(data))+base64.StdEncoding.EncodeToString(raw))
	cmd := exec.CommandContext(ctx, "/usr/bin/ssh", args...)
	if !o.app {
		cmd.Stderr = os.Stderr
	}
	cmd.WaitDelay = time.Second
	return cmd, data, nil
}

func (o options) send(ctx context.Context, archive string, r request) (response, error) {
	var reply response
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	cmd, data, err := o.ssh(ctx, archive, r)
	if err != nil {
		return reply, err
	}
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return reply, err
	}
	if err = cmd.Start(); err != nil {
		return reply, err
	}
	body, err := io.ReadAll(io.LimitReader(out, 16385))
	out.Close()
	if e := cmd.Wait(); e != nil {
		switch cmd.ProcessState.ExitCode() {
		case 255:
			return reply, failure{"ssh_failed", "verify your SSH login and host key in Terminal"}
		case 23:
			return reply, ErrPortTaken
		}
		return reply, gatewayFailed
	}
	if err != nil || len(body) > 16384 || json.Unmarshal(body, &reply) != nil {
		return reply, gatewayFailed
	}
	return reply, nil
}
