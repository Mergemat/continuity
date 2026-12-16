//go:build !windows

package setup

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Mergemat/continuity/internal/buildinfo"
	"github.com/Mergemat/continuity/internal/identity"
)

func TestUpgradeLocal(t *testing.T) {
	for _, args := range [][]string{{"--app", "--yes"}, {"--full-tunnel"}} {
		if _, err := parseOptions(append([]string{"myserver", "--upgrade-gateway"}, args...)); err == nil {
			t.Fatal("accepted conflicting options")
		}
	}
	var out bytes.Buffer
	if err := Run(t.Context(), []string{"myserver", "--upgrade-gateway", "--dry-run"}, nil, &out); err != nil ||
		!strings.Contains(out.String(), "interrupts current sessions") || strings.Contains(out.String(), "Install the Mac core") {
		t.Fatal(err, out.String())
	}
	o, err := parseOptions([]string{"myserver", "--upgrade-gateway", "--name", "VPS"})
	if err != nil || o.destination() != nil || !o.upgrade || !slices.Contains(sshArgs(o), "StrictHostKeyChecking=yes") {
		t.Fatal("upgrade must use a known SSH host key")
	}
	cfg := t.TempDir()
	conf := fmt.Sprintf("[[node]]\nname='VPS'\nfull_tunnel=true\nlink='continuity://%s@192.0.2.42:8443?stream=1&udp=1'\n", o.device)
	path := filepath.Join(cfg, "config.toml")
	if err := os.WriteFile(path, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := existingPairing(cfg, &o); err == nil {
		t.Fatal("upgraded with no local identity")
	}
	if _, err := os.Lstat(filepath.Join(cfg, "continuity")); !os.IsNotExist(err) {
		t.Fatal("created identity during upgrade")
	}
	device, err := PrepareDevice(cfg, o.device)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := existingPairing(cfg, &o); err == nil {
		t.Fatal("upgraded without pinned gateway")
	}
	gateway, _ := fixtureGateway(t, "192.0.2.42")
	if err := SaveGateway(cfg, o.device, "192.0.2.42", []byte(gateway)); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*options){
		func(o *options) { o.port++ }, func(o *options) { o.address = "192.0.2.43" }, func(o *options) { o.name = "other" },
		func(o *options) { o.allPorts = true }, func(o *options) { o.device = "mac-aaaaaaaaaaaaaaaa" },
	} {
		bad := o
		change(&bad)
		if _, err := existingPairing(cfg, &bad); err == nil {
			t.Fatal("accepted a different pairing")
		}
	}
	preserveSetupBuildInfo(t)
	buildinfo.Version = upgradeRelease
	buildinfo.LinuxAMD64SHA256, buildinfo.LinuxARM64SHA256 = strings.Repeat("a", 64), strings.Repeat("b", 64)
	buildinfo.LinuxAMD64BinarySHA256, buildinfo.LinuxARM64BinarySHA256 = strings.Repeat("c", 64), strings.Repeat("d", 64)
	if _, err := script(o, device); err == nil {
		t.Fatal("emitted unpinned upgrade")
	}
	want, err := existingPairing(cfg, &o)
	if err != nil || !bytes.Equal(want, device) || o.pinned == nil || o.address != "192.0.2.42" {
		t.Fatal("did not recover existing address and pins", err)
	}
	payload, err := script(o, device)
	pin := fmt.Sprintf("%x", sha256.Sum256([]byte(o.address+"\n"+gateway)))
	if err != nil || !strings.Contains(payload, "upgrade_gateway='true'") || !strings.Contains(payload, "gateway_pin='"+pin+"'") {
		t.Fatal("missing paired upgrade prologue", err)
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != conf {
		t.Fatal("modified local profile")
	}
}

func TestUpgradeReleaseMatchesInstaller(t *testing.T) {
	if strings.Count(installer, "\ntarget_release = '") != 1 ||
		!strings.Contains(installer, "\ntarget_release = '"+upgradeRelease+"'\n") {
		t.Fatal("gateway upgrade target in remote.sh must match upgradeRelease")
	}
}

func TestGatewayUpgrade(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("requires Python 3")
	}
	dir := t.TempDir()
	cert, _, err := identity.NewPair("127.0.0.1", 90)
	if err != nil {
		t.Fatal(err)
	}
	public, private := fixtureGateway(t, "192.0.2.42")
	for name, data := range map[string]string{"installer": installer, "gateway.pem": public, "gateway.key": private, "device.pem": string(pem.EncodeToMemory(cert))} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.CommandContext(t.Context(), "python3", "-I", "testdata/upgrade.py", dir)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "CONTINUITY_TEST_RELEASES=" + os.Getenv("CONTINUITY_TEST_RELEASES"),
		"CONTINUITY_TEST_TARGETS=" + os.Getenv("CONTINUITY_TEST_TARGETS")}
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatal(err, string(raw))
	}
	t.Log(string(raw))
}

func TestSavedProfileGuard(t *testing.T) {
	for _, kind := range []string{"new", "gateway-installed-before-pin", "pin-installed-before-profile", "complete-pair", "saved-lost-pin", "saved-lost-all", "saved-different-ip"} {
		t.Run(kind, func(t *testing.T) {
			bin, dir := newCelareTest(t)
			o, e := parseOptions([]string{"root@192.0.2.1"})
			if e != nil || o.destination() != nil {
				t.Fatal(e)
			}
			initial := strings.HasPrefix(kind, "saved") || kind == "complete-pair"
			if initial {
				address := o.address
				if kind == "saved-different-ip" {
					address = "192.0.2.2"
				}
				putCelareConfig(t, dir, fmt.Sprintf("[[node]]\nname='My VPS'\nlink='continuity://%s@%s:8443?stream=1&udp=1'\n", o.device, address))
			}
			var old []byte
			if kind != "new" && kind != "saved-lost-all" {
				old, e = PrepareDevice(dir, o.device)
				if e != nil {
					t.Fatal(e)
				}
				if kind != "saved-lost-pin" && kind != "gateway-installed-before-pin" {
					c, _, err := identity.NewPair(o.address, 90)
					if err != nil {
						t.Fatal(err)
					}
					if e = SaveGateway(dir, o.device, o.address, pem.EncodeToMemory(c)); e != nil {
						t.Fatal(e)
					}
				}
			}
			e = chooseRouting(t.Context(), celareCLI{bin, dir}, &o, bufio.NewReader(strings.NewReader("")), io.Discard)
			if e != nil {
				t.Fatal(e)
			}
			var pub []byte
			if o.previous.IsValid() != initial {
				t.Fatal("lost pairing state")
			}
			if o.previous.IsValid() {
				if _, err := firstPairing(dir, &o); err == nil {
					t.Fatal("saved profile entered first pairing")
				}
				pub, e = existingPairing(dir, &o)
			} else {
				pub, e = firstPairing(dir, &o)
			}
			if strings.HasPrefix(kind, "saved") {
				if e == nil {
					t.Fatalf("accepted %s", kind)
				}
				if kind == "saved-lost-all" {
					if _, e = os.Lstat(filepath.Join(dir, "continuity")); !os.IsNotExist(e) {
						t.Fatal("recreated absent directory")
					}
				}
			} else if e != nil || len(pub) == 0 || len(old) > 0 && !bytes.Equal(pub, old) || (o.pinned != nil) != (kind == "pin-installed-before-profile" || kind == "complete-pair") {
				t.Fatal("valid pairing unavailable", e)
			}
			if o.pinned != nil && !slices.Contains(sshArgs(o), "StrictHostKeyChecking=yes") {
				t.Fatal("pinned retry should require known SSH host")
			}
			if kind == "new" {
				putCelareConfig(t, dir, fmt.Sprintf("[[node]]\nname='My VPS'\nlink='continuity://%s@192.0.2.1:8443?stream=1&udp=1'\n", o.device))
				if _, err := firstPairing(dir, &o); err == nil {
					t.Fatal("ignored a profile published during setup")
				}
			}
		})
	}
}
