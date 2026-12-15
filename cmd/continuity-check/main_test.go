package main

import (
	"context"
	"crypto/tls"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestIdentities(t *testing.T) {
	dir := t.TempDir()
	alice, bob, eve := filepath.Join(dir, "alice"), filepath.Join(dir, "bob"), filepath.Join(dir, "eve")
	for _, id := range []string{alice, bob, eve} {
		if err := keygen(id); err != nil {
			t.Fatal(err)
		}
		if err := keygen(id); err == nil {
			t.Fatal("overwrote existing identity")
		}
		if _, err := credentials(id, id+".pem", true); err == nil {
			t.Fatal("accepted own certificate")
		}
	}
	for _, test := range []struct {
		name, client, server string
		valid                bool
	}{
		{"verified", alice, bob, true},
		{"unknown client", eve, bob, false},
		{"unknown server", alice, eve, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			clientCfg, err := credentials(test.client, bob+".pem", false)
			if err != nil {
				t.Fatal(err)
			}
			serverCfg, err := credentials(test.server, alice+".pem", true)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			done := make(chan error, 1)
			go func() {
				c, err := handshake(ctx, clientCfg, false, l.Addr().String())
				if c != nil {
					defer c.NetConn().Close()
				}
				done <- err
			}()
			raw, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			serverErr := tls.Server(raw, serverCfg).HandshakeContext(ctx)
			clientErr := <-done
			if (serverErr == nil && clientErr == nil) != test.valid || ctx.Err() != nil {
				t.Fatalf("client=%v server=%v", clientErr, serverErr)
			}
		})
	}
}
