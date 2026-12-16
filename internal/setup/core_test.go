package setup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCoreUpdateCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "continuity-core")
	want := sha256.Sum256([]byte("core 0.2.0"))
	if matchesCore(path, want) {
		t.Fatal("missing helper passed")
	}
	for _, contents := range []string{"core 0.1.1", "core 0.2.0", "core 0.2.0 modified"} {
		if err := os.WriteFile(path, []byte(contents), 0755); err != nil {
			t.Fatal(err)
		}
		if matchesCore(path, want) != (contents == "core 0.2.0") {
			t.Fatalf("incorrect update decision for %q", contents)
		}
	}
}

func TestCoreReleasePin(t *testing.T) {
	dir := t.TempDir()
	path, link := filepath.Join(dir, "continuity-core"), filepath.Join(dir, "linked")
	payload := []byte("known release")
	if err := os.WriteFile(path, payload, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(payload)
	pin := hex.EncodeToString(want[:])
	for _, tc := range []struct {
		name, path, pin string
		mode            os.FileMode
		ok              bool
	}{
		{"release", path, pin, 0755, true},
		{"homebrew", path, pin, 0555, true},
		{"missing", path, "", 0755, false},
		{"malformed", path, strings.Repeat("z", 64), 0755, false},
		{"short", path, pin[:62], 0755, false},
		{"mismatch", path, strings.Repeat("0", 64), 0755, false},
		{"link", link, pin, 0755, false},
		{"directory", dir, pin, 0755, false},
		{"data", path, pin, 0644, false},
		{"group-write", path, pin, 0775, false},
		{"world-write", path, pin, 0757, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}
			got, err := verifySource(tc.path, tc.pin)
			if (err == nil) != tc.ok || tc.ok && got != want {
				t.Fatalf("unexpected verification error %v", err)
			}
		})
	}
	if err := os.Chmod(path, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("another build"), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := verifySource(path, pin); err == nil {
		t.Fatal("accepted replaced core")
	}
}

func TestCoreLocalOnly(t *testing.T) {
	for _, args := range [][]string{nil, {"--help"}, {"help"}, {"-h"}} {
		var out bytes.Buffer
		if err := Core(t.Context(), args, &out); err != nil || !strings.Contains(out.String(), "core update") || !strings.Contains(out.String(), "core status") {
			t.Fatal(args, err)
		}
	}
	for _, args := range [][]string{{"update", "--yes"}, {"status", "root@example.org"}, {"delete"}, {"install", "/tmp/file"}, {"help", "update"}} {
		var out bytes.Buffer
		if err := Core(t.Context(), args, &out); err == nil || !strings.Contains(err.Error(), "use continuity core") || out.Len() != 0 {
			t.Fatal(args, err)
		}
	}
}

func TestUntrustedCoreParent(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	if _, err := installedCore(filepath.Join(dir, "Helpers", "continuity-core"), [sha256.Size]byte{}); err == nil {
		t.Fatal("accepted writable grandparent")
	}
}
