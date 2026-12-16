//go:build !windows

package setup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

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
        key = Path('private.pem')
        (state / 'gateway.key').write_bytes(key.read_bytes() if key.exists() else b'server-only key')
        return done()
    assert args[0:2] == ['systemctl', '--no-pager']
    cmd = args[2]
    if cmd == 'show':
        if args[3] == '--property=Version':
            return done('252.5-1')
        if not unit.exists():
            return done('LoadState=not-found\n', 4)
        active = 'inactive' if Path('stopped').exists() else 'active'
        return done(f'LoadState=loaded\nFragmentPath={unit}\nActiveState={active}\nMainPID=42\n')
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
    assert url == f'https://github.com/Mergemat/continuity/releases/download/v0.2.2/continuity-0.2.2-linux-{arch}.tar.gz'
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

// macOS system Python uses LibreSSL without Ed25519 key loading. Use a
// matching P-256 key on macOS and the actual managed key type on Linux.
func fixtureGateway(t *testing.T, addr string) (string, string) {
	t.Helper()
	if runtime.GOOS == "linux" {
		cert, key, err := identity.NewPair(addr, 90)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(cert)), string(pem.EncodeToMemory(key))
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1),
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	for _, ip := range strings.Split(addr, ",") {
		template.IPAddresses = append(template.IPAddresses, net.ParseIP(ip))
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func TestRemoteSetup(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("requires Python 3")
	}
	preserveSetupBuildInfo(t)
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
	for _, scenario := range []string{"install", "ipv6", "paired", "private-bind", "clock", "busy", "checksum", "binary", "foreign", "account", "daemon-reload", "start", "udp", "private"} {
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
			if err := os.Symlink(path(home+"/continuity"), path("proc/42/exe")); err != nil {
				t.Fatal(err)
			}
			address, suffix := "0500000A", "" // 10.0.0.5 in /proc/net
			if scenario == "ipv6" {
				address, suffix = "B80D0120000000000000000042000000", "6" // 2001:db8::42
			}
			socketTable := "header\n0: " + address + ":20FB 0000:0000 0A - - - - - 100\n"
			write("proc/42/net/tcp"+suffix, socketTable)
			if scenario != "udp" {
				write("proc/42/net/udp"+suffix, socketTable)
			}
			bind, advertised, override, machine := "10.0.0.5", "198.51.100.7", "198.51.100.7", "aarch64"
			amd, arm := strings.Repeat("0", 64), digest
			amdBin, armBin := amd, fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))
			if scenario == "binary" {
				armBin = amdBin
			}
			if scenario == "private-bind" {
				override = ""
			}
			if scenario == "ipv6" {
				bind, advertised, override, machine = "2001:db8::42", "2001:db8::42", "", "x86_64"
				amd, arm = arm, amd
				amdBin, armBin = armBin, amdBin
			}
			public := fresh(advertised)
			if scenario == "paired" {
				var key string
				public, key = fixtureGateway(t, advertised)
				write("private.pem", key)
			}
			write("public.pem", public)
			write("linux.tar.gz", archive.String())
			if scenario == "checksum" {
				write("linux.tar.gz", "bad archive")
			}
			if scenario == "foreign" {
				write(unit, "unrelated service")
			}
			server := src
			buildinfo.Version, buildinfo.LinuxAMD64SHA256, buildinfo.LinuxARM64SHA256 = "0.2.2", amd, arm
			buildinfo.LinuxAMD64BinarySHA256, buildinfo.LinuxARM64BinarySHA256 = amdBin, armBin
			o := options{port: 8443, address: override, allPorts: scenario == "ipv6", device: "mac-123456789abcdef0"}
			run := func(cert, failure string) {
				t.Helper()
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
				cmd.Stdin = strings.NewReader(args + server)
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
			if scenario == "paired" {
				cfg := filepath.Join(dir, "local")
				local, pin, err := prepareDevice(cfg, o.device)
				if err != nil || pin != nil {
					t.Fatal("unexpected prior pairing", err)
				}
				run(string(local), "")
				if err := SaveGateway(cfg, o.device, advertised, []byte(public)); err != nil {
					t.Fatal(err)
				}
				local, pin, err = prepareDevice(cfg, o.device)
				if err != nil || pin == nil {
					t.Fatal("missing local pairing", err)
				}
				// Model the v0.2.1 manifest with the tiny fixture executable.
				const archivePin = "2b5752362efdace94ccb42470fa97d89cd03eafff527dab7c37bf8a4d654d62f"
				const exePin = "e1adb867c491273b26832c7de13e42191a268e3f56d4795de0d0fa13b510a670"
				hash := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
				const managed = home + "/state/managed.json"
				current := read(managed)
				saved := strings.NewReplacer("0.2.2", "0.2.1", digest, archivePin).Replace(current)
				write("actions", "")
				retry := func(failure string) { run(string(local), failure) }
				// A forged local manifest must fail even when it claims the
				// current release version and the expected archive checksum.
				o.pinned = pin
				retry("")
				write(home+"/continuity", "other")
				write(managed, strings.Replace(current, hash(payload), hash("other"), 1))
				retry("Installed Linux binary checksum mismatch")
				write(home+"/continuity", payload)
				o.pinned = nil
				// Optionally check both published archives against the actual
				// embedded pins. Neither Linux binary runs on the test host.
				if releases := os.Getenv("CONTINUITY_TEST_021_ARCHIVES"); releases != "" {
					o.pinned = pin
					for arch, cpu := range map[string]string{"amd64": "x86_64", "arm64": "aarch64"} {
						file := filepath.Join(releases, "continuity-0.2.1-linux-"+arch+".tar.gz")
						archive, err := os.ReadFile(file)
						if err != nil {
							t.Fatal(err)
						}
						bin, err := exec.Command("tar", "-xOf", file, "continuity").Output()
						if err != nil {
							t.Fatal(err)
						}
						machine = cpu
						write(home+"/continuity", string(bin))
						write(managed, strings.NewReplacer(archivePin, hash(string(archive)), hash(payload), hash(string(bin))).Replace(saved))
						retry("")
					}
					machine, o.pinned = "aarch64", nil
					write(home+"/continuity", payload)
				}
				server = strings.Replace(server, exePin, hash(payload), 1)
				write(managed, saved)
				retry("differ") // Existing device alone cannot authorize an older gateway.
				o.pinned = pin
				retry("")
				if read(managed) != saved || read(home+"/continuity") != payload || read(home+"/state/gateway.key") != read("private.pem") {
					t.Fatal("changed the paired gateway")
				}
				o.address = "192.0.2.22"
				if _, err := script(o, local); err == nil {
					t.Fatal("allowed a changed public address")
				}
				o.address = ""
				if _, err := readEndpoint(o, []byte("CONTINUITY_READY 192.0.2.22 8443 "+encode(public))); err == nil {
					t.Fatal("accepted the pinned certificate at a different address")
				}
				if _, err := readEndpoint(o, []byte("CONTINUITY_READY "+advertised+" 8443 "+encode(fresh(advertised)))); err == nil {
					t.Fatal("accepted a changed receipt certificate")
				}
				o.address = override
				o.port++
				retry("differ")
				o.port--
				service := read(unit)
				write(unit, service+"# modified\n")
				retry("service differs")
				write(unit, service)
				if err := os.Chmod(path(managed), 0666); err != nil {
					t.Fatal(err)
				}
				retry("unsafe file")
				if err := os.Chmod(path(managed), 0600); err != nil {
					t.Fatal(err)
				}
				buildinfo.Version = "0.2.5"
				retry("differ")
				buildinfo.Version = "0.2.2"
				run(device, "another device")
				o.allPorts = true
				retry("differ")
				o.allPorts = false
				machine = "x86_64"
				retry("differ")
				machine = "aarch64"
				write(managed, strings.Replace(saved, archivePin, digest, 1))
				retry("differ")
				write(managed, strings.Replace(saved, "0.2.1", "0.2.0", 1))
				retry("differ")
				// Rewriting the local manifest to agree with a modified
				// executable or gateway certificate must not grant trust.
				write(home+"/continuity", "other")
				write(managed, strings.Replace(saved, hash(payload), hash("other"), 1))
				retry("differ")
				write(home+"/continuity", payload)
				other := fresh(advertised)
				write(home+"/state/gateway.pem", other)
				write(managed, strings.Replace(saved, hash(public), hash(other), 1))
				retry("identity differs")
				write(home+"/state/gateway.pem", public)
				_, otherKey := fixtureGateway(t, advertised)
				write(home+"/state/gateway.key", otherKey)
				write(managed, strings.Replace(saved, hash(read("private.pem")), hash(otherKey), 1))
				retry("key and certificate")
				write(home+"/state/gateway.key", read("private.pem"))
				write(managed, saved)
				if err := os.Rename(path("proc/42/exe"), path("original")); err != nil {
					t.Fatal(err)
				}
				write("proc/42/exe", payload)
				retry("must already be running")
				if err := os.Rename(path("original"), path("proc/42/exe")); err != nil {
					t.Fatal(err)
				}
				write("stopped", "")
				retry("must already be running")
				if err := os.Rename(path(home), path("missing")); err != nil {
					t.Fatal(err)
				}
				retry("missing")
				if strings.TrimSpace(strings.ReplaceAll(read("actions"), "show\n", "")) != "" {
					t.Fatal("expected only status queries on a paired retry", read("actions"))
				}
				return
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
				"binary": "Linux binary checksum mismatch",
				"clock":  "Clock check failed", "private-bind": "--address", "busy": "UDP port 8443", "checksum": "checksum mismatch", "foreign": "conflicts",
				"account": "Existing account", "daemon-reload": "daemon-reload failed",
				"start": "start continuity-gateway.service failed", "udp": "failed to listen",
				"private": "public certificate",
			}[scenario]
			run(device, want)
			if scenario == "binary" && (strings.Contains(read("actions"), "keygen") || strings.Contains(read("actions"), "start")) {
				t.Fatal("unverified binary was run")
			}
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

func TestRemoteDual(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("requires Python 3")
	}
	dir := t.TempDir()
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("installer", installer)
	for name, ips := range map[string]string{
		"device": "127.0.0.1", "single": "192.0.2.42",
		"v4": "192.0.2.42,2001:db8::42", "v6": "2001:db8::42,192.0.2.42",
	} {
		public, private := fixtureGateway(t, ips)
		write(name+".pem", public)
		if name != "device" {
			write(name+".key", private)
		}
	}
	cmd := exec.CommandContext(t.Context(), "python3", "-I", "testdata/dual.py", dir)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatal(err, string(raw))
	}
	t.Log(string(raw))
}
