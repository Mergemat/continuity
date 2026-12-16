package relay

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
)

// Holding the transport itself must not let a succession of resumes
// accumulate unbounded workers, even across a single peer socket.
func TestUDPReplyDisplacementBound(t *testing.T) {
	target := localUDP(t)
	g := NewGateway(t.Context(), map[identity.Pin]Policy{{1}: {Limit: 1}})
	defer g.Close()
	hold, release := context.WithTimeout(t.Context(), 5*time.Second)
	defer release()
	policy := Policy{Limit: 1, DialUDP: func(netip.AddrPort) (*net.UDPConn, error) {
		return net.DialUDP("udp4", nil, target.LocalAddr().(*net.UDPAddr))
	}}
	attach := func(id string, epoch uint64, want int) (*udpSession, string, *udpAttachment, context.Context, *handoverDatagrams) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		stream := &handoverDatagrams{frames: make(chan []byte, 1), hold: hold.Done()}
		a := &udpAttachment{stop: cancel}
		a.sender.stream = stream
		a.ready.Store(true)
		h := make(http.Header)
		setUDPResume(h, id, epoch, "")
		u, key, status := g.bindUDP(identity.Pin{1}, policy, h, a)
		if status != want {
			t.Fatalf("epoch %d status %d want %d", epoch, status, want)
		}
		return u, key, a, ctx, stream
	}
	u, key, current, active, stream := attach("new", 0, http.StatusOK)
	u.forward(current, testTarget, []byte{1})
	var request [2]byte
	target.SetReadDeadline(time.Now().Add(time.Second))
	n, peer, err := target.ReadFromUDPAddrPort(request[:])
	if err != nil || n != 1 {
		t.Fatal("missing upstream request", err)
	}
	for i := 0; i <= maxRetiredUDP; i++ {
		if _, err := target.WriteToUDPAddrPort([]byte{byte(i + 1)}, peer); err != nil {
			t.Fatal(err)
		}
		select {
		case <-stream.frames:
		case <-time.After(time.Second):
			t.Fatal("reader did not start", i)
		}
		if i < maxRetiredUDP {
			_, _, current, active, stream = attach(key, uint64(i+1), http.StatusOK)
		}
	}
	attach(key, maxRetiredUDP+1, http.StatusTooManyRequests)
	u.mu.Lock()
	intact := u.epoch == maxRetiredUDP && u.active == current && u.displaced == maxRetiredUDP && len(u.peers) == 1
	u.mu.Unlock()
	if !intact || active.Err() != nil || hold.Err() != nil {
		t.Fatal("limit changed current reader or attachment")
	}
	release()
	deadline := time.Now().Add(time.Second)
	for {
		u.mu.Lock()
		released := u.displaced == 0
		u.mu.Unlock()
		if released {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("waiting writers did not release their slots")
		}
		time.Sleep(time.Millisecond)
	}
	resumed, _, _, _, _ := attach(key, maxRetiredUDP+1, http.StatusOK)
	if resumed != u {
		t.Fatal("displacement rejection consumed epoch")
	}
}

// Even with no destination socket, an attachment can own two retry
// workers. Model their delayed shutdown by holding detach until release.
func TestUDPReplyRetryHandlerLimit(t *testing.T) {
	g := NewGateway(t.Context(), map[identity.Pin]Policy{{1}: {Limit: 1}})
	defer g.Close()
	var held []*udpAttachment
	var u *udpSession
	defer func() {
		for _, a := range held {
			u.detach(a, false)
		}
	}()
	attach := func(id string, epoch uint64, want int) string {
		t.Helper()
		a := &udpAttachment{stop: func() {}, retryWorker: true}
		h := make(http.Header)
		setUDPResume(h, id, epoch, "")
		next, key, status := g.bindUDP(identity.Pin{1}, Policy{Limit: 1}, h, a)
		if status == http.StatusOK {
			u = next
			held = append(held, a)
		}
		if status != want {
			t.Fatalf("epoch %d status %d want %d", epoch, status, want)
		}
		return key
	}
	id := attach("new", 0, http.StatusOK)
	for i := 1; i <= maxRetiredUDP; i++ {
		attach(id, uint64(i), http.StatusOK)
	}
	attach(id, maxRetiredUDP+1, http.StatusTooManyRequests)
	u.mu.Lock()
	intact := u.retryHandlers == 1+maxRetiredUDP && u.epoch == maxRetiredUDP && u.active == held[len(held)-1]
	u.mu.Unlock()
	if !intact {
		t.Fatal("retry capacity rejection mutated the current attachment")
	}
	u.detach(held[0], true)
	held = held[1:]
	attach(id, maxRetiredUDP+1, http.StatusOK)
}
