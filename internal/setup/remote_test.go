//go:build !windows

package setup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mergemat/continuity/internal/buildinfo"
	"github.com/Mergemat/continuity/internal/identity"
)

// The embedded installer runs under sh -s. Keep all its paths in t.TempDir
// and replace every external action before invoking main.
const remoteFakes = `
def lookup(name):
    if os.getenv('FAIL') == 'account':
        return name
    raise KeyError(name)
pwd.getpwnam = grp.getgrnam = lookup
def fake_run(args, **kwargs):
    def done(stdout='', code=0):
        return subprocess.CompletedProcess(args, code, stdout)
    with open('actions', 'a') as f:
        print(args[2] if args[0] == 'systemctl' else args[1], file=f)
    if args[0] == str(binary):
        assert args[1:] == ['keygen', '-id', 'gateway', '-ips', os.getenv('GATEWAY'), '-days', '90']
        assert binary.read_bytes() == b'test executable'
        (state / 'gateway.pem').write_bytes(Path('public.pem').read_bytes())
        (state / 'gateway.key').write_bytes(b'server-only key')
        return done()
    assert args[0:2] == ['systemctl', '--no-pager']
    cmd = args[2]
    if cmd == 'show':
        if args[3] == '--property=Version':
            return done('252.5-1')
        if not unit.exists():
            return done('LoadState=not-found\n', 4)
        return done(f'LoadState=loaded\nFragmentPath={unit}\nActiveState=active\nMainPID=42\n')
    if cmd == os.getenv('FAIL'):
        return done('', 1)
    return done()
subprocess.run = fake_run
shutil.which = lambda name: '/fake/systemctl'
time.sleep = lambda seconds: None
class Response(io.BytesIO):
    def geturl(self):
        return 'https://example.invalid/'
def fetch(url, **kwargs):
    arch = 'amd64' if os.getenv('FAIL') == 'ipv6' else 'arm64'
    assert url == f'https://github.com/Mergemat/continuity/releases/download/v0.1.0/continuity-0.1.0-linux-{arch}.tar.gz'
    with open('actions', 'a') as f:
        print('download', file=f)
    return Response(Path('linux.tar.gz').read_bytes())
urllib.request.urlopen = fetch
class FakeSocket:
    def __init__(self, family, kind):
        self.kind = kind
    def __enter__(self):
        return self
    def __exit__(self, *args):
        pass
    def bind(self, addr):
        assert addr == (os.getenv('SSH_CONNECTION').split()[2], 8443)
        if self.kind == socket.SOCK_DGRAM and os.getenv('FAIL') == 'busy':
            raise OSError('Address already in use')
socket.socket = FakeSocket
`

func TestRemoteSetup(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("requires Python 3")
	}
	version, x86, arm64 := buildinfo.Version, buildinfo.LinuxAMD64SHA256, buildinfo.LinuxARM64SHA256
	defer func() {
		buildinfo.Version, buildinfo.LinuxAMD64SHA256, buildinfo.LinuxARM64SHA256 = version, x86, arm64
	}()
	src := installer
	for from, to := range map[string]string{
		"Path('/opt/continuity-gateway')":                        "Path.cwd() / 'opt/continuity-gateway'",
		"Path('/etc/systemd/system/continuity-gateway.service')": "Path.cwd() / 'units/continuity-gateway.service'",
		"Path('/proc')":              "Path.cwd() / 'proc'",
		"os.geteuid() == 0":          "True",
		"sys.platform == 'linux'":    "True",
		"os.uname().machine":         "os.getenv('MACHINE')",
		"if __name__ == '__main__':": remoteFakes + "\nif __name__ == '__main__':",
	} {
		if strings.Count(src, from) != 1 {
			t.Fatalf("sandbox requires exactly one %q", from)
		}
		src = strings.Replace(src, from, to, 1)
	}
	fresh := func(ips string) string {
		cert, _, err := identity.NewPair(ips, 90)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(cert))
	}
	device := fresh("127.0.0.1")
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	payload := "test executable"
	if err := tw.WriteHeader(&tar.Header{Name: "continuity", Mode: 0755, Size: int64(len(payload))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(archive.Bytes()))
	const home = "opt/continuity-gateway"
	const unit = "units/continuity-gateway.service"
	const link = "units/multi-user.target.wants/continuity-gateway.service"
	encode := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for _, scenario := range []string{"install", "ipv6", "private-bind", "clock", "busy", "checksum", "foreign", "account", "daemon-reload", "start", "udp", "private"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			path := func(name string) string { return filepath.Join(dir, name) }
			write := func(name, value string) {
				t.Helper()
				if err := os.WriteFile(path(name), []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			read := func(name string) string {
				t.Helper()
				b, err := os.ReadFile(path(name))
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			for _, sub := range []string{"opt", "units/multi-user.target.wants", "proc/42/fd", "proc/42/net"} {
				if err := os.MkdirAll(path(sub), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink("socket:[100]", path("proc/42/fd/1")); err != nil {
				t.Fatal(err)
			}
			const socketTable = "header\n0: IP:20FB 0000:0000 0A - - - - - 100\n"
			write("proc/42/net/tcp", socketTable)
			if scenario != "udp" {
				write("proc/42/net/udp", socketTable)
			}
			bind, advertised, override, machine := "10.0.0.5", "198.51.100.7", "198.51.100.7", "aarch64"
			amd, arm := strings.Repeat("0", 64), digest
			if scenario == "private-bind" {
				override = ""
			}
			if scenario == "ipv6" {
				bind, advertised, override, machine = "2001:db8::42", "2001:db8::42", "", "x86_64"
				amd, arm = arm, amd
			}
			public := fresh(advertised)
			write("public.pem", public)
			write("linux.tar.gz", archive.String())
			if scenario == "checksum" {
				write("linux.tar.gz", "bad archive")
			}
			if scenario == "foreign" {
				write(unit, "unrelated service")
			}
			run := func(cert, failure string) {
				t.Helper()
				buildinfo.Version, buildinfo.LinuxAMD64SHA256, buildinfo.LinuxARM64SHA256 = "0.1.0", amd, arm
				o := options{port: 8443, address: override, allPorts: scenario == "ipv6", device: "mac-123456789abcdef0"}
				if scenario == "install" {
					o.target = "root@" + advertised
					o.address = ""
					if err := o.destination(); err != nil || o.address != advertised {
						t.Fatal("lost public address when provisioning behind NAT")
					}
				}
				body, err := script(o, []byte(cert))
				if err != nil || !strings.HasSuffix(body, installer) {
					t.Fatalf("unexpected setup script: %v", err)
				}
				args := strings.TrimSuffix(body, installer)
				if scenario == "clock" {
					args += "client_time=1\n"
				}
				if scenario == "private" {
					// Simulate malformed input even though the sender would reject it.
					args = strings.Replace(args, encode(cert), encode(cert+"-----BEGIN PRIVATE KEY-----\n"), 1)
				}
				cmd := exec.Command("sh", "-s")
				cmd.Dir = dir
				cmd.Env = []string{"SSH_CONNECTION=192.0.2.1 22 " + bind + " 22", "FAIL=" + scenario, "GATEWAY=" + advertised, "MACHINE=" + machine}
				cmd.Stdin = strings.NewReader(args + src)
				var stdout, stderr bytes.Buffer
				cmd.Stdout, cmd.Stderr = &stdout, &stderr
				err = cmd.Run()
				if failure != "" {
					if err == nil || stdout.Len() != 0 || !strings.Contains(stderr.String(), failure) {
						t.Fatalf("wanted failure %q, got %v %q %q", failure, err, stdout.String(), stderr.String())
					}
				} else if err != nil || stdout.String() != "CONTINUITY_READY "+advertised+" 8443 "+encode(public)+"\n" {
					t.Fatalf("unexpected response %v %q %q", err, stdout.String(), stderr.String())
				} else if ep, err := readEndpoint(o, stdout.Bytes()); err != nil || ep.ip != advertised || string(ep.pem) != public {
					t.Fatalf("failed to parse pairing receipt: %v", err)
				}
				if strings.Contains(stderr.String(), "server-only key") {
					t.Fatal("private key in diagnostics")
				}
			}
			if scenario == "ipv6" {
				run(device, "")
				if strings.Count(read(home+"/state/server.json"), "1-52,54-65535") != 2 {
					t.Fatal("extended grant missing")
				}
				if !strings.Contains(read(home+"/state/server.json"), "[2001:db8::42]:8443") {
					t.Fatal("missing IPv6 listener")
				}
				return
			}
			if scenario == "install" {
				run(device, "")
				run(device, "")
				run(fresh("127.0.0.1"), "another device")
				if !strings.Contains(read(home+"/state/server.json"), `"auto_limit": true`) {
					t.Fatal("expected a paired gateway to use automatic capacity")
				}
				if strings.Contains(read(home+"/state/server.json"), "_ports") {
					t.Fatal("unexpected additional grant")
				}
				if strings.Count(read("actions"), "download") != 1 || strings.Count(read("actions"), "start") != 1 || read(home+"/state/gateway.key") != "server-only key" {
					t.Fatal("replaced a working installation")
				}
				if !strings.Contains(read(home+"/state/server.json"), "10.0.0.5:8443") || !strings.Contains(read(unit), "DynamicUser=yes") {
					t.Fatal("unexpected service")
				}
				write(home+"/state/server.json", "foreign config")
				run(device, "differ")
				if read(home+"/state/server.json") != "foreign config" {
					t.Fatal("overwrote foreign config")
				}
				return
			}
			want := map[string]string{
				"clock": "Clock check failed", "private-bind": "--address", "busy": "UDP port 8443", "checksum": "checksum mismatch", "foreign": "conflicts",
				"account": "Existing account", "daemon-reload": "daemon-reload failed",
				"start": "start continuity-gateway.service failed", "udp": "failed to listen",
				"private": "public certificate",
			}[scenario]
			run(device, want)
			for _, name := range []string{home, unit, link} {
				if name == unit && scenario == "foreign" && read(unit) == "unrelated service" {
					continue
				}
				if _, err := os.Lstat(path(name)); !os.IsNotExist(err) {
					t.Errorf("left %s behind", name)
				}
			}
		})
	}
}
