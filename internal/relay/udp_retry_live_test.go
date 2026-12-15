package relay

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/ports"
	"github.com/quic-go/quic-go"
)

// Only the client is instrumented. Lose the request before QUIC and the
// reply after QUIC. Match the application ID, independent of concurrent
// sequence assignment. Feedback and repeats always use the real stream.
type retryLiveWire struct {
	datagrams
	lost, split [2]atomic.Int32
	dup         []byte // owned by the receive loop
}

func (w *retryLiveWire) original(b []byte, leg int) (drop, duplicate bool) {
	first := len(b) > 5 && b[0] == 1
	if first {
		b = b[5:]
	}
	// Five retry bytes, ten IPv4 SOCKS bytes, then the application ID.
	if len(b) <= 15 || b[0] != retryData || b[15] == 0 {
		return false, false
	}
	id := b[15]
	if id%16 == 0 || id%16 == 5 {
		w.lost[leg].Add(1)
		if first {
			w.split[leg].Add(1)
		}
		return true, false
	}
	return false, id == 1
}

func (w *retryLiveWire) SendDatagram(b []byte) error {
	if len(b) > 1150 {
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1150}
	}
	drop, dup := w.original(b, 0)
	if drop {
		return nil
	}
	if dup {
		if err := w.datagrams.SendDatagram(b); err != nil {
			return err
		}
	}
	return w.datagrams.SendDatagram(b)
}

func (w *retryLiveWire) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	if w.dup != nil {
		b := w.dup
		w.dup = nil
		return b, nil
	}
	for {
		b, err := w.datagrams.ReceiveDatagram(ctx)
		if err != nil {
			return nil, err
		}
		drop, dup := w.original(b, 1)
		if drop {
			continue
		}
		if dup {
			w.dup = bytes.Clone(b)
		}
		return b, nil
	}
}

func retryLivePayload(id, leg byte) []byte {
	p := make([]byte, [4]int{maxPayload, 32, 640, 1200}[id%4])
	p[0] = id
	for i := 1; i < len(p); i++ {
		p[i] = byte(i) + id*17 + leg
	}
	return p
}

// UDP_RETRY_LIVE=1 go test -race -count=10 -run '^TestUDPRetryLive$' -v ./internal/relay
func TestUDPRetryLive(t *testing.T) {
	if os.Getenv("UDP_RETRY_LIVE") != "1" {
		t.Skip("set UDP_RETRY_LIVE=1 for full duplex loopback HTTP/3")
	}
	const count = 96
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	lab, pool, cfg, target := startLab(t, "", 1)
	pool.retry = true
	l, err := pool.open(ctx, cfg, lab.client.Remote, "new", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	defer func() { cancel(); l.close(false); target.Close(); workers.Wait() }()
	client := l.sender.retry
	if client == nil || !validHandle(l.handle) {
		t.Fatal("retry negotiation failed")
	}
	wire := &retryLiveWire{datagrams: l.stream}
	l.sender.stream = wire
	workers.Go(func() { client.run(ctx, &l.sender) })
	// Establish the one upstream socket before sending independent traffic
	// in each direction. The test gateway maps testTarget to loopback.
	if err := l.sender.send(append(udpHeader(nil, testTarget), 0)); err != nil {
		t.Fatal(err)
	}
	var buf [maxPacket]byte
	target.SetDeadline(time.Now().Add(4 * time.Second))
	n, peer, err := target.ReadFromUDPAddrPort(buf[:])
	if err != nil || n != 1 || buf[0] != 0 {
		t.Fatal("missing initial request", err)
	}
	u := lab.session()
	if u == nil {
		t.Fatal("missing association")
	}
	u.mu.Lock()
	active := u.active
	u.mu.Unlock()
	if active == nil || !active.ready.Load() || active.sender.retry == nil {
		t.Fatal("gateway did not enable retry")
	}
	server := active.sender.retry

	type delivery struct {
		leg  byte
		data []byte
	}
	got := make(chan delivery, 2*count+16)
	receive := func(leg byte, p []byte) {
		select {
		case got <- delivery{leg, bytes.Clone(p)}:
		case <-ctx.Done():
		}
	}
	workers.Go(func() {
		a := assembler{retry: client}
		a.receivePackets(ctx, wire, ports.Set{}, func(src netip.AddrPort, _, p []byte) {
			if src != testTarget {
				t.Error("unexpected source")
			}
			receive(1, p)
		})
	})
	workers.Go(func() {
		for {
			n, from, err := target.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			if from != peer {
				t.Error("upstream socket changed")
			}
			receive(0, buf[:n])
		}
	})
	// Pace well below QUIC queue limits. Two writers share the client
	// sender while a third independently drives replies from the target.
	for start := 1; start <= 2; start++ {
		workers.Go(func() {
			for i := start; i <= count && ctx.Err() == nil; i += 2 {
				if err := l.sender.send(append(udpHeader(nil, testTarget), retryLivePayload(byte(i), 0)...)); err != nil {
					if ctx.Err() == nil {
						t.Error(err)
					}
					return
				}
				time.Sleep(6 * time.Millisecond)
			}
		})
	}
	workers.Go(func() {
		for i := 1; i <= count && ctx.Err() == nil; i++ {
			if _, err := target.WriteToUDPAddrPort(retryLivePayload(byte(i), 1), peer); err != nil {
				if ctx.Err() == nil {
					t.Error(err)
				}
				return
			}
			time.Sleep(3 * time.Millisecond)
		}
	})
	var seen [2][count + 1]bool
	for i := range 2 * count {
		select {
		case d := <-got:
			if len(d.data) == 0 || d.data[0] == 0 || d.data[0] > count {
				t.Fatal("unexpected delivery")
			}
			id := d.data[0]
			if seen[d.leg][id] || !bytes.Equal(d.data, retryLivePayload(id, d.leg)) {
				t.Fatalf("duplicate or corrupt leg=%d id=%d", d.leg, id)
			}
			seen[d.leg][id] = true
		case <-ctx.Done():
			t.Fatalf("received %d/%d, client and server recovered %d/%d", i, 2*count, client.recovered.Load(), server.recovered.Load())
		}
	}
	select {
	case <-got:
		t.Fatal("extra delivery")
	case <-time.After(2 * retryQuiet):
	}
	for leg, sender := range []*retryPeer{client, server} {
		receiver := []*retryPeer{server, client}[leg]
		lost, split := wire.lost[leg].Load(), wire.split[leg].Load()
		sent, asked, recovered := sender.repeats.Load(), receiver.asked.Load(), receiver.recovered.Load()
		t.Logf("leg=%d delivered=%d dropped=%d split_losses=%d requested=%d repeated=%d recovered=%d", leg, count, lost, split, asked, sent, recovered)
		if lost != count/8 || split != count/16 || sent != count/8 || asked != sent || recovered != sent {
			t.Fatal("unexpected loss or replay")
		}
	}
	// Release while both directions are still writing on this association.
	busy := make(chan struct{})
	workers.Go(func() {
		for i := 0; ctx.Err() == nil; i++ {
			if l.sender.send(append(udpHeader(nil, testTarget), 0)) != nil {
				return
			}
			if _, err := target.WriteToUDPAddrPort([]byte{0}, peer); err != nil {
				return
			}
			if i == 4 {
				close(busy)
			}
			time.Sleep(time.Millisecond)
		}
	})
	select {
	case <-busy:
	case <-ctx.Done():
		t.Fatal("could not resume traffic")
	}
	if err := l.control(recordRelease, time.Second); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for lab.session() != nil {
		if time.Now().After(deadline) {
			t.Fatal("gateway retained association after release")
		}
		time.Sleep(time.Millisecond)
	}
	g := lab.gateway
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.udp) != 0 || lab.calls.Load() != 1 {
		t.Fatal("gateway leaked an association or redialed")
	}
	for _, n := range g.counts {
		if n != 0 {
			t.Fatal("gateway retained quota")
		}
	}
}
