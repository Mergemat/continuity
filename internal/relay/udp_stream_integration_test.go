package relay

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
)

func TestUDPStreamDelivery(t *testing.T) {
	target := localUDP(t)
	l := setupUDPLimit(t, target.LocalAddr().(*net.UDPAddr), "", 2)
	cfg, _, err := identity.Load(l.client.Identity, []string{l.client.ServerCertificate}, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	pool := newUDPPool(ctx, cfg, "")
	defer pool.close()
	pool.ordered = true
	open := func() *udpLink {
		t.Helper()
		link, err := pool.open(ctx, cfg, l.client.Remote, "new", 0, "")
		if err != nil {
			t.Fatal(err)
		}
		if link.sender.records == nil || link.repair || !validHandle(link.handle) {
			t.Fatal("missing exclusive stream negotiation")
		}
		deadline, _ := ctx.Deadline()
		link.stream.SetDeadline(deadline)
		return link
	}
	link := open()
	defer link.close(false)
	u := l.session()
	if u == nil {
		t.Fatal("missing session")
	}
	var buf [maxPacket]byte
	probe := func() {
		t.Helper()
		if err := link.control(recordProbe, time.Second); err != nil {
			t.Fatal(err)
		}
		if kind, p, err := readRecord(link.stream, buf[:]); err != nil || kind != recordProbe || p != nil {
			t.Fatal("missing probe echo", kind, err)
		}
	}
	probe()
	payload := bytes.Repeat([]byte{0, 1, 2, 255}, maxPayload/4)
	request := append(udpHeader(nil, testTarget), payload...)
	if err := link.sender.send(request); err != nil {
		t.Fatal(err)
	}
	target.SetReadDeadline(time.Now().Add(time.Second))
	n, peer, err := target.ReadFromUDPAddrPort(buf[:])
	if err != nil || !bytes.Equal(payload, buf[:n]) {
		t.Fatal("invalid upstream payload", err)
	}
	if _, err := target.WriteToUDPAddrPort(payload, peer); err != nil {
		t.Fatal(err)
	}
	if kind, p, err := readRecord(link.stream, buf[:]); err != nil || kind != recordData || !bytes.Equal(p, request) {
		t.Fatal("invalid maximum-size reply", kind, len(p), err)
	}

	// Bad framing or a forbidden destination ends only that CONNECT.
	// An appended probe must not be processed after the offending record.
	invalid := [][]byte{{recordData, 0, 0}}
	for _, dst := range []string{"127.0.0.1:443", "1.1.1.1:53"} {
		p := append(udpHeader(nil, netip.MustParseAddrPort(dst)), 42)
		invalid = append(invalid, append([]byte{recordData, 0, byte(len(p))}, p...))
	}
	for i, record := range invalid {
		bad := open()
		if bad.conn != link.conn {
			t.Fatal("missing pooled transport")
		}
		if _, err := bad.stream.Write(append(record, recordProbe)); err != nil {
			t.Fatal(err)
		}
		_, _, err := readRecord(bad.stream, buf[:])
		var timeout net.Error
		if err == nil || errors.As(err, &timeout) && timeout.Timeout() || ctx.Err() != nil {
			t.Fatal("invalid record did not terminate its stream", i, err)
		}
		bad.close(false)
		deadline := time.Now().Add(time.Second)
		for l.session() != u {
			if time.Now().After(deadline) {
				t.Fatal("invalid association retained", i)
			}
			time.Sleep(time.Millisecond)
		}
		probe()
	}
	if err := link.control(recordRelease, time.Second); err != nil {
		t.Fatal(err)
	}
	select {
	case <-u.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("explicit release retained the session")
	}
}

func TestNativeUDPStreamResume(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Native requires macOS interface binding")
	}
	target := localUDP(t)
	l := setupUDP(t, target.LocalAddr().(*net.UDPAddr), "v4")
	c := l.client
	c.SOCKS, c.Interface = false, "lo0"
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	native, err := NewNative(ctx, NativeConfig{ClientConfig: c, UDPStream: true})
	if err != nil {
		t.Fatal(err)
	}
	defer native.Close()
	disableUnpairedTCP(native.pool, c)
	app, flow := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		native.UDP(ctx, flow, testTarget)
	}()
	defer func() { app.Close(); cancel(); <-done }()
	deadline, _ := ctx.Deadline()
	app.SetDeadline(deadline)
	target.SetReadDeadline(deadline)
	var buf [64]byte
	send := func(value byte) netip.AddrPort {
		t.Helper()
		if _, err := app.Write([]byte{value}); err != nil {
			t.Fatal(err)
		}
		n, peer, err := target.ReadFromUDPAddrPort(buf[:])
		if err != nil || n != 1 || buf[0] != value {
			t.Fatal("missing upstream request", value, err)
		}
		return peer
	}
	peer := send(1)
	reply := func(value byte) {
		t.Helper()
		if _, err := target.WriteToUDPAddrPort([]byte{value}, peer); err != nil {
			t.Fatal(err)
		}
		if n, err := app.Read(buf[:]); err != nil || n != 1 || buf[0] != value {
			t.Fatal("invalid downlink reply", value, err)
		}
	}
	reply(2)
	u := l.session()
	if u == nil {
		t.Fatal("missing session")
	}
	active := func() *udpAttachment {
		u.mu.Lock()
		defer u.mu.Unlock()
		return u.active
	}
	first := active()
	if first == nil || !first.ready.Load() || first.sender.records == nil {
		t.Fatal("missing stream writer")
	}
	first.stop()
	for {
		next := active()
		if next != nil && next != first && next.ready.Load() {
			if next.sender.records == nil || next.sender.records == first.sender.records || next.sender.repair != nil {
				t.Fatal("invalid replacement stream writer")
			}
			break
		}
		if ctx.Err() != nil {
			t.Fatal("missing replacement attachment")
		}
		time.Sleep(time.Millisecond)
	}
	// A reply to the original socket must reach the new stream before
	// the application submits any more packets.
	reply(3)
	if send(4) != peer || l.calls.Load() != 1 {
		t.Fatal("resume replaced the upstream socket")
	}
	app.Close()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("native shutdown blocked")
	}
	select {
	case <-u.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("native close did not release the session")
	}
}
