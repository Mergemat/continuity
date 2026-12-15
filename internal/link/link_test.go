package link

import (
	"net"
	"testing"
)

func TestAddressRules(t *testing.T) {
	const a = "127.0.0.1:18443"
	const b = "[::1]:18443"
	for _, tt := range []struct {
		primary, secondary, other string
		listen, ok                bool
	}{
		{a, a, b, false, true}, {b, b, a, true, true}, {a, "127.0.0.1:18444", b, false, true},
		{a, b, "", false, true}, {a, b, b, false, false}, {a, a, "127.0.0.2:8443", false, false},
		{a, a, "[::ffff:127.0.0.1]:8080", false, false}, {a, a, "[::]:443", true, false},
		{a, a, "[::1%lo0]:443", false, false}, {"localhost:8443", a, b, false, false},
		{a, a, "[ff02::1]:443", false, false}, {a, a, "[::1]:0", false, false},
		{"0.0.0.0:8100", "0.0.0.0:8100", "", true, true},
		{"0.0.0.0:8100", "0.0.0.0:8100", "", false, false},
	} {
		got, err := addresses(tt.primary, tt.secondary, tt.other, tt.listen)
		if (err == nil) != tt.ok {
			t.Errorf("%+v: pairs=%v err=%v", tt, got, err)
		}
	}
}

func TestBindIsAtomic(t *testing.T) {
	occupied, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	lease, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a, b := lease.Addr().String(), occupied.LocalAddr().String()
	lease.Close()
	if sockets, err := Listen(a, a, b); err == nil {
		sockets.Close()
		t.Fatal("accepted a partial listener group")
	}
	occupied.Close()
	sockets, err := Listen(a, a, b)
	if err != nil {
		t.Fatal("leaked listener after bind failure", err)
	}
	sockets.Close()
}
