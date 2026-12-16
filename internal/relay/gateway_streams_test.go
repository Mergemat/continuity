package relay

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// A full set of long-lived downloads and uploads must leave room for
// control requests on the same HTTP/3 connection.
func TestGatewayHTTP3StreamHeadroom(t *testing.T) {
	dir := t.TempDir()
	server, device := filepath.Join(dir, "server"), filepath.Join(dir, "device")
	for _, id := range []string{server, device} {
		if err := identity.Generate(id, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	cfg, pins, err := identity.Load(server, []string{device + ".pem"}, true)
	if err != nil {
		t.Fatal(err)
	}
	client, _, err := identity.Load(device, []string{server + ".pem"}, false)
	if err != nil {
		t.Fatal(err)
	}
	client.NextProtos = []string{http3.NextProtoH3}
	// Fix the budget independently of the host's memory and file limits.
	const sessions = 64
	g := &Gateway{ceiling: sessions, policies: map[identity.Pin]Policy{pins[0]: {Web: true, Limit: sessions}}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tcp, udp := pairedListener(t)
	defer udp.Close()
	bindings := link.Bindings{{TCP: tcp, UDP: udp}}
	done := make(chan error, 1)
	go func() { done <- bindings.Serve(ctx, cfg, g, nil) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	addr := udp.LocalAddr().String()
	conn, err := quic.DialAddr(ctx, addr, client, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	h3 := new(http3.Transport).NewClientConn(conn)
	// Reserve stream IDs without writing data or opening upstream sockets.
	for i := range 2 * sessions {
		if _, err := conn.OpenStream(); err != nil {
			t.Fatalf("stream %d: %v", i+1, err)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+addr+"/packet", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h3.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Continuity-Packet") != "1" {
		t.Fatalf("packet check: %s", resp.Status)
	}
}
