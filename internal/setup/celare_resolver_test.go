package setup

import (
	"errors"
	"testing"
)

func TestCelareResolverPreflight(t *testing.T) {
	bin, dir := newCelareTest(t)
	c := celareCLI{bin, dir}
	for _, host := range []string{
		"100.64.0.1", "192.0.2.1", "198.18.0.1", "[2001:db8::1]", "[2002::1]",
		"[64:ff9b::a00:1]", "[::ffff:1.1.1.1]", "[2606:4700:4700::1111%25en0]",
	} {
		settings := `dns = ["https://` + host + `/dns-query"]`
		path := putCelareConfig(t, dir, settings)
		o := options{name: "Home", device: "mac"}
		if _, err := c.check(t.Context(), o); !errors.Is(err, errNeedsFullTunnel) {
			t.Errorf("shared resolver %q should require a routing decision, got %v", host, err)
		}
		o.fullTunnel = true
		if state, err := c.check(t.Context(), o); err != nil || !state.fullTunnel {
			t.Errorf("explicit full tunnel should ignore shared resolver %q: %v", host, err)
		}
		if readCelareTestFile(t, path) != settings {
			t.Fatal("preflight changed shared resolver settings")
		}
	}
}
