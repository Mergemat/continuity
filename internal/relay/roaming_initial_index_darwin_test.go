package relay

import (
	"errors"
	"net"
	"path/filepath"
	"testing"

	"github.com/Mergemat/continuity/internal/identity"
)

// A same-name interface can be recreated between the initial grant
// and a later fresh packet dial, even before the first handover.
func TestRoamingInitialInterface(t *testing.T) {
	dev, err := net.InterfaceByName("lo0")
	if err != nil || dev.Flags&net.FlagLoopback == 0 {
		t.Skip("loopback unavailable")
	}
	dir := t.TempDir()
	server, device := filepath.Join(dir, "gateway"), filepath.Join(dir, "device")
	for _, p := range []string{server, device} {
		if err := identity.Generate(p, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	dst := localUDP(t)
	c := ClientConfig{Identity: device, ServerCertificate: server + ".pem", Remote: dst.LocalAddr().String(), Interface: dev.Name, UDP: true}
	n, err := NewNative(t.Context(), NativeConfig{ClientConfig: c, Managed: true, UDPStream: true})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if n.udp.index != dev.Index {
		t.Errorf("initial managed UDP index %d, want %d", n.udp.index, dev.Index)
	}
	// Synthesize reuse of the name with a different kernel index before
	// the first actual QUIC dial, without changing a host interface.
	n.udp.index = dev.Index + 1
	if _, err := n.udp.acquire(t.Context(), c.Remote); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("interface replacement accepted: %v", err)
	}
}
