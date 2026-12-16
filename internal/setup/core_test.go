package setup

import (
	"crypto/sha256"
	"os"
	"path/filepath"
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
