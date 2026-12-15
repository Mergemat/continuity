package ports

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	g, err := Parse("22,8443,65534-65535", "3478-3481")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= 65535; i++ {
		tcp := i == 22 || i == 80 || i == 443 || i == 8443 || i >= 65534
		udp := i == 443 || i >= 3478 && i <= 3481
		if g.TCP.AllowsTCP(uint16(i)) != tcp || g.UDP.AllowsUDP(uint16(i)) != udp {
			t.Fatal(i)
		}
	}
	for _, bad := range []string{"0", "53", "52-54", "65536", "01", "-1", "1-", "80,", "1,1", "2-6,6-8", "2-1", "1-2-3", "1 2", "80:90", "*", "1\r\n2", strings.Repeat("1", 1025)} {
		if _, e := Parse(bad, ""); e == nil {
			t.Errorf("accepted %q", bad)
		}
		if _, e := Parse("", bad); e == nil {
			t.Errorf("accepted UDP %q", bad)
		}
	}
}
