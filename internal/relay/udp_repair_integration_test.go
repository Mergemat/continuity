package relay

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
)

func TestUDPRepairNegotiation(t *testing.T) {
	target := localUDP(t)
	l := newUDPLab(t, target.LocalAddr().(*net.UDPAddr))
	cfg, _, err := identity.Load(l.client.Identity, []string{l.client.ServerCertificate}, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	pool := newUDPPool(ctx, cfg, "")
	defer pool.close()
	pool.repair = true
	link, err := pool.open(ctx, cfg, l.client.Remote, "new", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if !link.repair || !validHandle(link.handle) {
		t.Fatal("missing repair or session negotiation")
	}
	request := append(udpHeader(nil, testTarget), 42)
	send := func(l *udpLink) netip.AddrPort {
		t.Helper()
		if err := l.sender.send(request); err != nil {
			t.Fatal(err)
		}
		target.SetReadDeadline(time.Now().Add(time.Second))
		var buf [64]byte
		n, peer, err := target.ReadFromUDPAddrPort(buf[:])
		if err != nil || n != 1 || buf[0] != 42 {
			t.Fatal("invalid request", err)
		}
		return peer
	}
	peer := send(link)

	// Discard one original after HTTP/3 delivery to exercise real gateway
	// parity without relying on QUIC packet boundaries or receive order.
	for i := range repairCount {
		if _, err := target.WriteToUDPAddrPort([]byte{byte(i)}, peer); err != nil {
			t.Fatal(err)
		}
	}
	var decoder repairDecoder
	var missing, recovered []byte
	for range repairCount + 1 {
		b, err := link.stream.ReceiveDatagram(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) > 5 && b[0] == repairFirst {
			missing = bytes.Clone(b[5:])
			continue
		}
		if _, p := decoder.accept(b, time.Now()); p != nil {
			recovered = bytes.Clone(p)
		}
	}
	if missing == nil || !bytes.Equal(recovered, missing) {
		t.Fatalf("unexpected recovery %x", recovered)
	}

	// An ordinary CONNECT resuming this same session must receive plain
	// replies even though its predecessor negotiated repair.
	plain, err := openUDP(ctx, cfg, l.client.Remote, link.handle, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	defer plain.close(false)
	if plain.repair {
		t.Fatal("repair persisted without opt-in")
	}
	if send(plain) != peer {
		t.Fatal("resumption changed upstream socket")
	}
	if _, err := target.WriteToUDPAddrPort([]byte{42}, peer); err != nil {
		t.Fatal(err)
	}
	got, err := plain.stream.ReceiveDatagram(ctx)
	if err != nil || !bytes.Equal(got, request) {
		t.Fatalf("unexpected ordinary reply %x, err %v", got, err)
	}
}

func TestNativeUDPRepairResume(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Native requires macOS interface binding")
	}
	target := localUDP(t)
	l := setupUDP(t, target.LocalAddr().(*net.UDPAddr), "v4")
	c := l.client
	c.SOCKS, c.Interface = false, "lo0"
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	native, err := NewNative(ctx, NativeConfig{ClientConfig: c, UDPRepair: true})
	if err != nil {
		t.Fatal(err)
	}
	defer native.Close()
	app, flow := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		native.UDP(ctx, flow, testTarget)
	}()
	defer func() {
		app.Close()
		cancel()
		<-done
	}()
	deadline, _ := ctx.Deadline()
	app.SetDeadline(deadline)
	target.SetReadDeadline(deadline)
	if _, err := app.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	var buf [64]byte
	n, peer, err := target.ReadFromUDPAddrPort(buf[:])
	if err != nil || n != 1 || buf[0] != 1 {
		t.Fatal("missing initial request", err)
	}
	reply := func(value byte) {
		t.Helper()
		if _, err := target.WriteToUDPAddrPort([]byte{value}, peer); err != nil {
			t.Fatal(err)
		}
		if n, err := app.Read(buf[:]); err != nil || n != 1 || buf[0] != value {
			t.Fatalf("missing reply %d, err %v", value, err)
		}
	}
	reply(2)
	u := l.session()
	if u == nil {
		t.Fatal("missing session")
	}
	u.mu.Lock()
	first := u.active
	u.mu.Unlock()
	if first == nil || !first.ready.Load() || first.sender.repair == nil {
		t.Fatal("missing initial repair negotiation")
	}
	first.stop()
	for {
		u.mu.Lock()
		next := u.active
		u.mu.Unlock()
		if next != nil && next != first && next.ready.Load() {
			if next.sender.repair == nil || first.sender.repair == next.sender.repair {
				t.Fatal("expected a fresh repair encoder on resume")
			}
			break
		}
		if ctx.Err() != nil {
			t.Fatal("no replacement attachment")
		}
		time.Sleep(time.Millisecond)
	}
	// Both attachments begin at group zero, slot zero. Retaining the
	// decoder would suppress this reply as a duplicate.
	reply(3)
}
