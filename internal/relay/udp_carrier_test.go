package relay

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
	"github.com/quic-go/quic-go/http3"
)

func TestNativeUDPCarrier(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Native requires macOS interface binding")
	}
	t.Run("H3-H2-H3", func(t *testing.T) { testNativeUDPCarrier(t, false) })
	t.Run("H2-only", func(t *testing.T) { testNativeUDPCarrier(t, true) })
}

func testNativeUDPCarrier(t *testing.T, mute bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	dir := t.TempDir()
	server, device := filepath.Join(dir, "gateway"), filepath.Join(dir, "device")
	for _, id := range []string{server, device} {
		if err := identity.Generate(id, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	cfg, pins, err := identity.Load(server, []string{device + ".pem"}, true)
	if err != nil {
		t.Fatal(err)
	}
	target := localUDP(t)
	l := &udpLab{}
	policy := Policy{Web: true, Limit: 1, DialUDP: func(dst netip.AddrPort) (*net.UDPConn, error) {
		if dst != testTarget {
			return nil, ErrDenied
		}
		l.calls.Add(1)
		return net.DialUDP("udp4", nil, target.LocalAddr().(*net.UDPAddr))
	}}
	l.gateway = NewGateway(ctx, map[identity.Pin]Policy{pins[0]: policy})
	defer l.gateway.Close()
	tcp, udp := pairedListener(t)
	defer udp.Close()
	carriers := []int{3, 2, 3}
	if mute {
		sw := &udpSwitch{PacketConn: udp}
		sw.mute.Store(true)
		udp = sw
		carriers = []int{2}
	}
	b := link.Bindings{{TCP: tcp, UDP: udp}}
	exit := make(chan error, 1)
	go func() { exit <- b.Serve(ctx, cfg, l.gateway, nil) }()
	defer func() {
		cancel()
		select {
		case err := <-exit:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("gateway shutdown stuck")
		}
	}()
	c := ClientConfig{Remote: tcp.Addr().String(), Identity: device, ServerCertificate: server + ".pem", Interface: "lo0", UDP: true}
	n, err := NewNative(ctx, NativeConfig{ClientConfig: c, UDPStream: true})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if err = n.Check(ctx); err != nil {
		t.Fatal(err)
	}
	n.udp.mu.Lock()
	address, h2 := n.udp.preferred, n.udp.preferH2
	n.udp.mu.Unlock()
	if address != c.Remote || h2 != mute || l.session() != nil {
		t.Fatal("unexpected grant or occupied slot", address, h2)
	}

	app, flow := net.Pipe()
	done := make(chan struct{})
	go func() { defer close(done); n.UDP(ctx, flow, testTarget) }()
	defer func() {
		app.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("native flow did not exit")
		}
	}()
	deadline, _ := ctx.Deadline()
	app.SetDeadline(deadline)
	target.SetDeadline(deadline)
	var buf [maxPayload]byte
	send := func(value byte) netip.AddrPort {
		t.Helper()
		want := bytes.Repeat([]byte{value}, maxPayload)
		if _, err := app.Write(want); err != nil {
			t.Fatal(err)
		}
		n, peer, err := target.ReadFromUDPAddrPort(buf[:])
		if err != nil || !bytes.Equal(buf[:n], want) {
			t.Fatal("upstream", value, n, err)
		}
		return peer
	}
	peer := send(1)
	reply := func(value byte) {
		t.Helper()
		want := []byte{0, value, 255}
		if _, err := target.WriteToUDPAddrPort(want, peer); err != nil {
			t.Fatal(err)
		}
		n, err := app.Read(buf[:])
		if err != nil || !bytes.Equal(buf[:n], want) {
			t.Fatal("downstream", value, n, err)
		}
	}
	reply(2)
	u := l.session()
	if u == nil {
		t.Fatal("missing session")
	}
	var old *udpAttachment
	for epoch, version := range carriers {
		var a *udpAttachment
		for {
			u.mu.Lock()
			a = u.active
			current := u.epoch
			u.mu.Unlock()
			if a != nil && a != old && a.ready.Load() {
				if current != uint64(epoch) || a.sender.records == nil || a.sender.repair != nil {
					t.Fatal("wrong epoch or codec", current)
				}
				break
			}
			if ctx.Err() != nil || u.ctx.Err() != nil {
				t.Fatal("no replacement attachment", epoch)
			}
			time.Sleep(time.Millisecond)
		}
		_, isH2 := a.sender.records.stream.(h2Reply)
		_, isH3 := a.sender.records.stream.(*http3.Stream)
		if version == 2 && !isH2 || version == 3 && !isH3 {
			t.Fatalf("epoch %d: unexpected writer %T", epoch, a.sender.records.stream)
		}
		if old != nil {
			if old.sender.records == a.sender.records || !old.sender.records.closed.Load() {
				t.Fatal("old record writer still in use")
			}
			// A reply on the original socket must reach the new attachment
			// before the application sends another datagram.
			reply(byte(2*epoch + 1))
			if send(byte(2*epoch+2)) != peer || l.calls.Load() != 1 || l.session() != u {
				t.Fatal("handoff replaced upstream socket or session")
			}
		}
		if epoch == len(carriers)-1 {
			break
		}
		old = a
		a.stop()
	}
	app.Close()
	for {
		l.gateway.mu.Lock()
		released := len(l.gateway.udp) == 0 && l.gateway.counts[pins[0]] == 0
		l.gateway.mu.Unlock()
		if released {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("session slot not released")
		}
		time.Sleep(time.Millisecond)
	}
}
