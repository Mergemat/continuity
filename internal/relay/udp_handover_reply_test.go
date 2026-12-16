package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
)

// A send already waiting in QUIC's connection-wide datagram queue can
// outlive its HTTP stream. Only the test releases the old transport.
type handoverDatagrams struct {
	datagrams
	frames chan []byte
	hold   <-chan struct{}
}

func (d *handoverDatagrams) SendDatagram(b []byte) error {
	select {
	case d.frames <- bytes.Clone(b):
	default:
		return net.ErrClosed
	}
	if d.hold != nil {
		<-d.hold
		return net.ErrClosed
	}
	return nil
}

func TestUDPReplyHandover(t *testing.T) {
	t.Run("active", func(t *testing.T) { testUDPReplyHandover(t, false, nil) })
	t.Run("detached", func(t *testing.T) { testUDPReplyHandover(t, true, nil) })
}

func testUDPReplyHandover(t *testing.T, detach bool, stats *GatewayUDPStats) {
	target := localUDP(t)
	g := NewGateway(t.Context(), map[identity.Pin]Policy{{1}: {Limit: 1}})
	defer g.Close()
	// A watchdog also releases the old sender if replacement itself blocks.
	hold, release := context.WithTimeout(t.Context(), 4*time.Second)
	defer release()
	var dials int
	policy := Policy{Limit: 1, UDPStats: stats, DialUDP: func(dst netip.AddrPort) (*net.UDPConn, error) {
		if dst != testTarget {
			return nil, ErrDenied
		}
		dials++
		return net.DialUDP("udp4", nil, target.LocalAddr().(*net.UDPAddr))
	}}
	bind := func(id string, epoch uint64, stream *handoverDatagrams) (*udpSession, string, *udpAttachment, context.Context) {
		t.Helper()
		ctx, stop := context.WithCancel(t.Context())
		t.Cleanup(stop)
		a := &udpAttachment{stop: stop}
		h := make(http.Header)
		setUDPResume(h, id, epoch, "")
		u, handle, status := g.bindUDP(identity.Pin{1}, policy, h, a)
		if status != http.StatusOK || !validHandle(handle) {
			t.Fatal("bind UDP", status)
		}
		a.sender.stream = stream
		a.ready.Store(true)
		return u, handle, a, ctx
	}
	request := func(u *udpSession, a *udpAttachment, v byte) netip.AddrPort {
		t.Helper()
		u.forward(a, testTarget, []byte{v})
		var b [8]byte
		target.SetReadDeadline(time.Now().Add(time.Second))
		n, peer, err := target.ReadFromUDPAddrPort(b[:])
		if err != nil || n != 1 || b[0] != v {
			t.Fatal("wrong request", n, err)
		}
		return peer
	}
	reply := func(stream *handoverDatagrams, peer netip.AddrPort, v byte) {
		t.Helper()
		if _, err := target.WriteToUDPAddrPort([]byte{v}, peer); err != nil {
			t.Fatal(err)
		}
		select {
		case packet := <-stream.frames:
			dst, payload, ok := parseUDP(packet)
			if !ok || dst != testTarget || len(payload) != 1 || payload[0] != v {
				t.Fatal("wrong reply", v)
			}
		case <-time.After(time.Second):
			t.Fatalf("reply %d stalled behind retired attachment", v)
		}
	}
	old := &handoverDatagrams{frames: make(chan []byte, 1), hold: hold.Done()}
	u, id, first, oldCtx := bind("new", 0, old)
	peer := request(u, first, 1)
	reply(old, peer, 2) // The socket reader has entered the old SendDatagram.
	if detach {
		u.detach(first, true)
		first.stop()
	}

	fresh := &handoverDatagrams{frames: make(chan []byte, 1)}
	resumed, got, next, nextCtx := bind(id, 1, fresh)
	if resumed != u || got != id || oldCtx.Err() == nil || nextCtx.Err() != nil {
		t.Fatal("attachment was not replaced")
	}
	// The upstream can keep talking without another application write.
	reply(fresh, peer, 3)
	if request(u, next, 4) != peer || dials != 1 {
		t.Fatal("handover replaced the upstream socket")
	}
	reply(fresh, peer, 5)
	if hold.Err() != nil {
		t.Fatal("old datagram was released before handover")
	}
	displaced := func() int {
		u.mu.Lock()
		defer u.mu.Unlock()
		return u.displaced
	}
	if n := displaced(); n != 1 {
		t.Fatalf("expected one displaced sender, got %d", n)
	}
	// Let the old SendDatagram return an error. Wait for the retired
	// worker to finish cleanup before checking that the socket survived.
	release()
	deadline := time.Now().Add(time.Second)
	for displaced() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("retired sender did not exit")
		}
		time.Sleep(time.Millisecond)
	}
	if nextCtx.Err() != nil || request(u, next, 6) != peer || dials != 1 {
		t.Fatal("retired sender disrupted the replacement")
	}
	reply(fresh, peer, 7)
}

// Exercise the real UDP socket on each platform. A displaced sender that
// eventually fails must count once and leave the new association intact.
func TestGatewayUDPLogHandover(t *testing.T) {
	var buf bytes.Buffer
	off, stop := StartGatewayUDPLog(false, &buf)
	off.Forward(net.ErrClosed)
	stop()
	if off != nil || buf.Len() != 0 {
		t.Fatal("disabled metrics had side effects")
	}
	stats, flush := StartGatewayUDPLog(true, &buf)
	defer flush()
	testUDPReplyHandover(t, true, stats)
	flush()
	var report gatewayUDPWindow
	if err := json.Unmarshal(buf.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if !report.GatewayUDP || report.Handovers != 1 || report.Forwards != 3 || report.ForwardErrors != 0 ||
		report.Received != 4 || report.Submissions != 4 || report.SubmitErrors != 1 {
		t.Fatalf("unexpected report %+v", report)
	}
	if runtime.GOOS != "linux" && report.AgedSamples != 0 {
		t.Fatal("invented queue measurements")
	}
}
