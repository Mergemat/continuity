package setup

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/Mergemat/continuity/internal/buildinfo"
	"github.com/Mergemat/continuity/internal/identity"
)

func TestPlan(t *testing.T) {
	tests := []struct {
		args []string
		want []string
	}{
		{[]string{"root@192.0.2.10", "--dry-run", "--full-tunnel"}, []string{"Full tunnel", "blocks", "1.1.1.1", "Other profiles"}},
		{[]string{"192.0.2.10", "--dry-run"}, []string{"root@192.0.2.10", "8443", "Web only", "My VPS", "Celare 0.4.0+", "shares existing routing rules"}},
		{[]string{"--dry-run", "--all-ports", "--name", "Дом", "--port=9876", "--address", "2001:db8::3", "example"}, []string{"example", "Дом", "9876", "2001:db8::3", "All public"}},
		{[]string{"root@[2001:db8::1]", "--dry-run", "--ssh-port", "2022"}, []string{"root@2001:db8::1", "2022"}},
	}
	for _, tc := range tests {
		var out bytes.Buffer
		if err := Run(t.Context(), tc.args, strings.NewReader(""), &out); err != nil {
			t.Fatal(err)
		}
		for _, want := range append(tc.want, "No files changed and no connection made") {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%v: missing %q in %q", tc.args, want, out.String())
			}
		}
	}
	for _, args := range [][]string{
		{"--dry-run"}, {"--yes"}, {"root@192.0.2.10", "--dry-run", "--ssh-port=0"}, {"--dry-run", "host", "host2"}, {"host", "--dry-run", "--name", "bad\nname"},
		{"host", "--port=22", "--dry-run"}, {"host", "--ssh-port=-1", "--dry-run"}, {"root@-oProxyCommand=bad", "--dry-run"},
		{"root@host:22", "--dry-run"}, {"root@host/path", "--dry-run"}, {"joe:password@host", "--dry-run"},
		{"--dry-run", "--", "-V"}, {"[example]", "--dry-run"}, {"root@127.0.0.1", "--dry-run"},
		{"--dry-run", "--address=::", "host"}, {"--dry-run", "--address=::ffff:192.0.2.99", "host"},
		{"--dry-run", "--address=192.0.2.1';id;#", "host"}, {"--dry-run", "--address=fe80::1%en0", "host"},
	} {
		var out bytes.Buffer
		if err := Run(t.Context(), args, strings.NewReader(""), &out); err == nil || out.Len() != 0 || strings.Contains(err.Error(), "password@") {
			t.Errorf("not safely rejected: %q", args)
		}
	}
	var out bytes.Buffer
	if err := Run(t.Context(), []string{"--help"}, strings.NewReader(""), &out); err != nil || !strings.Contains(out.String(), "--all-ports") {
		t.Fatal("missing user help")
	}
}

func preserveSetupBuildInfo(t *testing.T) {
	t.Helper()
	for _, field := range []*string{&buildinfo.Version, &buildinfo.LinuxAMD64SHA256, &buildinfo.LinuxARM64SHA256,
		&buildinfo.LinuxAMD64BinarySHA256, &buildinfo.LinuxARM64BinarySHA256} {
		value := *field
		t.Cleanup(func() { *field = value })
	}
}

func TestSetupSSH(t *testing.T) {
	o := options{target: "root@192.0.2.10", sshPort: 2022, address: "192.0.2.10", port: 8443, name: "private-profile-name"}
	if err := o.destination(); err != nil {
		t.Fatal(err)
	}
	args := sshArgs(o)
	if !slices.Equal(args[len(args)-6:], []string{"-p", "2022", "--", "root@192.0.2.10", "sh", "-s"}) || !slices.Contains(args, "ForwardAgent=no") || !slices.Contains(args, "ClearAllForwardings=yes") {
		t.Fatal(args)
	}
	pub, key, err := identity.NewPair("192.0.2.10", 90)
	if err != nil {
		t.Fatal(err)
	}
	cert, secret := pem.EncodeToMemory(pub), pem.EncodeToMemory(key)
	preserveSetupBuildInfo(t)
	buildinfo.LinuxAMD64SHA256, buildinfo.LinuxARM64SHA256 = strings.Repeat("a", 64), strings.Repeat("b", 64)
	buildinfo.LinuxAMD64BinarySHA256, buildinfo.LinuxARM64BinarySHA256 = strings.Repeat("c", 64), strings.Repeat("d", 64)
	buildinfo.Version = "dev"
	if _, err := script(o, cert); err == nil {
		t.Fatal("accepted development payload")
	}
	buildinfo.Version = "0.2.2"
	for _, field := range []*string{&buildinfo.LinuxAMD64SHA256, &buildinfo.LinuxARM64SHA256,
		&buildinfo.LinuxAMD64BinarySHA256, &buildinfo.LinuxARM64BinarySHA256} {
		valid := *field
		for _, invalid := range []string{"", valid[1:], "'\necho bad\n"} {
			*field = invalid
			if _, err := script(o, cert); err == nil {
				t.Fatal("accepted an incomplete or unsafe release digest")
			}
		}
		*field = valid
	}
	data, err := script(o, cert)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.StdEncoding.EncodeToString
	if !strings.Contains(data, enc(cert)) || strings.Contains(data, enc(secret)) || strings.Contains(data, o.name) || strings.Contains(data, o.target) {
		t.Fatal("unexpected installer payload")
	}
	for _, invalid := range [][]byte{nil, secret, bytes.Join([][]byte{cert, secret}, nil), bytes.Join([][]byte{secret, cert}, nil), bytes.Join([][]byte{cert, cert}, nil)} {
		if _, err := script(o, invalid); err == nil {
			t.Error("accepted invalid public identity")
		}
	}
	for _, field := range []string{"ip", "id", "version"} {
		bad := o
		mods := "'\necho bad\n"
		switch field {
		case "ip":
			bad.address += mods
		case "id":
			bad.device += mods
		case "version":
			buildinfo.Version += mods
		}
		if _, err := script(bad, cert); err == nil {
			t.Error("accepted invalid " + field)
		}
		buildinfo.Version = "0.2.2"
	}
	result := "CONTINUITY_READY 192.0.2.10 8443 " + enc(cert)
	for _, s := range []string{"", result + " more", result + "\n" + result, strings.Replace(result, "8443", "443", 1), strings.Replace(result, "192.0.2.10", "192.0.2.11", 1), result + "^"} {
		if _, err := readEndpoint(o, []byte(s)); err == nil {
			t.Fatal("accepted invalid server receipt")
		}
	}
	var out receiptBuffer
	if _, err := io.Copy(&out, strings.NewReader(strings.Repeat("x", 40000))); err != nil || !out.overflow || out.data.Len() > 24<<10 {
		t.Fatal("oversize SSH output accepted")
	}
}

func TestPublicEndpoint(t *testing.T) {
	for _, tt := range []struct {
		args           []string
		target, public string
	}{
		{[]string{"--dry-run", "198.51.100.7", "--all-ports"}, "root@198.51.100.7", "198.51.100.7"},
		{[]string{"root@[2001:db8::2]"}, "root@2001:db8::2", "2001:db8::2"},
		{[]string{"root@10.1.0.4", "--address", "203.0.113.23"}, "root@10.1.0.4", "203.0.113.23"},
		{[]string{"my-alias"}, "my-alias", ""},
	} {
		o, err := parseOptions(tt.args)
		if err != nil {
			t.Fatal(err)
		}
		if err := o.destination(); err != nil || o.target != tt.target || o.address != tt.public {
			t.Errorf("unexpected SSH endpoint for %q: %v", tt.args, err)
		}
	}
}
