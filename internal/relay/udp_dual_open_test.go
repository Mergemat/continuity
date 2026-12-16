package relay

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/link"
)

// These UDP-only fixtures do not own TCP ports with the same numbers.
// Keep the genuine HTTP/2 fallback path, but fail before any TCP dial.
func disableUnpairedTCP(paths *link.Pool, client ClientConfig) {
	for _, addr := range []string{client.Remote, client.AlternateRemote} {
		paths.H2Transport(addr).(*http.Transport).DialContext = func(context.Context, string, string) (net.Conn, error) {
			return nil, io.ErrClosedPipe
		}
	}
}

// Lose the ordered opening response on the authenticated IPv6 connection.
// The other family still has QUIC, but TCP is unavailable on both. One
// gateway slot requires reopening the same ID rather than a second session.
func TestOrderedOpenAfterFamilyLoss(t *testing.T) {
	lab, p, cfg, target := startLab(t, "v6", 1)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client := lab.client
	paths, err := link.NewPool(ctx, cfg, new(net.Dialer), client.Remote, client.Remote, client.AlternateRemote)
	if err != nil {
		t.Fatal(err)
	}
	defer paths.Close()
	disableUnpairedTCP(paths, client)
	p.pinned, p.ordered = paths, true
	if _, err := p.acquire(ctx, client.Remote); err != nil {
		t.Fatal(err)
	}
	lab.v6.dropReplies.Store(true)
	stats := udpStats{started: time.Now()}
	stream, err := stats.open(ctx, cfg, client, p)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.close(false)
	if !stats.openRetry || !stats.initialAlternate || !stats.resumable || stream.h2 != nil || stream.sender.records == nil {
		t.Fatal("expected ordered retry on the other family")
	}
	u := lab.session()
	if u == nil {
		t.Fatal("missing unique gateway slot")
	}
	u.mu.Lock()
	reused := u.retried && u.opening != "" && u.epoch == 0
	u.mu.Unlock()
	if !reused {
		t.Fatal("lost opening identity")
	}
	if err := stream.sender.send(append(udpHeader(nil, testTarget), 42)); err != nil {
		t.Fatal(err)
	}
	target.SetReadDeadline(time.Now().Add(time.Second))
	var b [2]byte
	if n, _, err := target.ReadFromUDP(b[:]); err != nil || n != 1 || b[0] != 42 || lab.calls.Load() != 1 {
		t.Fatal("wrong delivery", err)
	}
}
