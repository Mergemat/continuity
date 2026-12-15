package main

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/link"
)

// Start both real HTTP stacks on loopback and exercise a transport loss.
// Client and server handshakes use the same pinned policy as the CLI.
func TestExchangeTransports(t *testing.T) {
	dir := t.TempDir()
	client, server := filepath.Join(dir, "client"), filepath.Join(dir, "server")
	for _, id := range []string{client, server} {
		if err := keygen(id, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	clientCfg, err := credentials(client, server+".pem", false)
	if err != nil {
		t.Fatal(err)
	}
	serverCfg, err := credentials(server, client+".pem", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, cut := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			pc.Close()
			t.Fatal(err)
		}
		udp, tcp := pc.LocalAddr().String(), l.Addr().String()
		done := make(chan error, 1)
		go func() {
			defer pc.Close()
			defer l.Close()
			done <- serveListeners(ctx, serverCfg, link.Bindings{{TCP: l, UDP: pc}})
		}()
		if err := checkExchange(ctx, clientCfg, udp, tcp, dialOptions{}, 4*time.Second, 2<<20, cut); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		cancel()
	}
}
