package relay

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestUDPQuietRecovery(t *testing.T)     { testUDPQuietRecovery(t, false) }
func TestUDPSaturatedRecovery(t *testing.T) { testUDPQuietRecovery(t, true) }

func TestUDPProgressAfterSend(t *testing.T) {
	var link udpLink
	if link.progressedAfterSend(5, 2288) {
		t.Fatal("no send baseline")
	}
	// An earlier reply was delivered to the app before the next send.
	// Its bytes are already accounted for, but packet accounting can lag.
	link.lastSendRX.Store(5)
	link.lastSendBytes.Store(2288)
	if link.progressedAfterSend(6, 2288) {
		t.Fatal("finishing an old packet cleared a later write")
	}
	if link.progressedAfterSend(5, 2320) {
		t.Fatal("unprocessed datagram cleared a pending write")
	}
	if !link.progressedAfterSend(6, 2320) {
		t.Fatal("missed a new packet after the write")
	}
}

func testUDPQuietRecovery(t *testing.T, saturate bool) {
	l, pool, cfg, target := startLab(t, "v4", 1)
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	initial, err := pool.open(ctx, cfg, l.client.Remote, "new", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	session := l.session()
	if initial.handle == "" || session == nil {
		t.Fatal("missing resumable session")
	}
	reply := make(chan byte, 1)
	c := &udpClient{pool: pool, receive: func(src netip.AddrPort, b []byte) error {
		if src != testTarget || len(b) != 1 {
			return ErrDenied
		}
		select {
		case reply <- b[0]:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}}
	send := func(link *udpLink, v byte) {
		t.Helper()
		if err := link.sender.send(append(udpHeader(nil, testTarget), v)); err != nil {
			t.Fatal(err)
		}
		c.noteSent(link)
	}
	read := func(v byte) netip.AddrPort {
		t.Helper()
		var buf [8]byte
		target.SetReadDeadline(time.Now().Add(time.Second))
		n, peer, err := target.ReadFromUDPAddrPort(buf[:])
		if err != nil || n != 1 || buf[0] != v {
			t.Fatal("unexpected upstream payload", n, buf[0], err)
		}
		return peer
	}
	// Establish an upstream socket before maintain snapshots the send count.
	send(initial, 1)
	peer := read(1)
	if saturate {
		l.v4.mute.Store(true)
	}
	ready, done := make(chan struct{}), make(chan struct{})
	var resumes, stalls int
	go func() {
		defer close(done)
		resumes, stalls, _ = c.maintain(ctx, l.client, initial, func() { close(ready) })
	}()
	var senders sync.WaitGroup
	defer func() {
		cancel()
		select {
		case <-done:
			if !t.Failed() && (resumes != 1 || stalls != 1) {
				t.Error("unexpected recovery count", resumes, stalls)
			}
		case <-time.After(2 * time.Second):
			t.Error("flow did not stop")
		}
		// A failing test may still have senders waiting in QUIC.
		if t.Failed() {
			pool.close()
			senders.Wait()
		}
	}()
	select {
	case <-ready:
	case <-ctx.Done():
		t.Fatal("monitor did not start")
	}
	if !saturate {
		// Let the monitor take its first sample. Both the reply and the
		// subsequent write fit comfortably inside the first 150 ms tick.
		time.Sleep(20 * time.Millisecond)
		if _, err := target.WriteToUDPAddrPort([]byte{2}, peer); err != nil {
			t.Fatal(err)
		}
		select {
		case v := <-reply:
			if v != 2 {
				t.Fatal("wrong reply")
			}
		case <-time.After(time.Second):
			t.Fatal("missing initial reply")
		}
		// An ACK already in flight can arrive after mute and legitimately
		// clear the final write. Drain the admitted bytes before submitting
		// it. One UDP datagram can contain several QUIC packets.
		l.v4.writeMu.Lock()
		l.v4.mute.Store(true)
		sent := l.v4.sentBytes
		l.v4.writeMu.Unlock()
		deadline := time.Now().Add(time.Second)
		for initial.conn.ConnectionStats().BytesReceived < sent {
			if time.Now().After(deadline) {
				t.Fatalf("gateway traffic still in flight: received %d of %d bytes", initial.conn.ConnectionStats().BytesReceived, sent)
			}
			time.Sleep(time.Millisecond)
		}
	}
	start := time.Now()
	writersDone := make(chan struct{})
	if saturate {
		// Several senders keep the 32-frame connection queue saturated.
		// An occasional QUIC probe can free a slot and wake a lone sender.
		for range 6 {
			senders.Go(func() {
				packet := append(udpHeader(nil, testTarget), make([]byte, 960)...)
				for c.current.Load() == initial {
					if initial.sender.send(packet) != nil {
						return
					}
					c.noteSent(initial)
				}
			})
		}
		go func() { senders.Wait(); close(writersDone) }()
	} else {
		// No further writes until the monitor itself restores the session.
		send(initial, 3)
		close(writersDone)
	}
	deadline := time.After(2 * time.Second)
	poll := time.NewTicker(5 * time.Millisecond)
	defer poll.Stop()
	var next *udpLink
	var congested bool
	for next == nil || next == initial {
		select {
		case <-done:
			t.Fatal("session ended during outage")
		case <-deadline:
			t.Fatalf("no handover: sent=%d replies=%d epoch=%d", c.sent.Load(), c.received.Load(), l.epoch())
		case <-poll.C:
			if c.sent.Load() > 32 && initial.writes.Load() > 1 {
				congested = true
			}
			next = c.current.Load()
		}
	}
	if next.remote != l.client.AlternateRemote || next.handle != initial.handle || next.epoch <= initial.epoch || l.session() != session {
		t.Fatal("lost session or wrong alternate")
	}
	if saturate && !congested {
		t.Fatal("did not observe multiple pending writes after filling the datagram queue")
	}
	select {
	case <-writersDone:
		if initial.writes.Load() != 0 {
			t.Fatal("old path still has pending writes")
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatalf("handover left %d blocked writes", initial.writes.Load())
	}
	send(next, 4)
	if read(4) != peer || l.calls.Load() != 1 {
		t.Fatal("changed upstream socket")
	}
	t.Logf("restored in %v", time.Since(start))
}
