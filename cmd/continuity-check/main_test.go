package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestIdentities(t *testing.T) {
	dir := t.TempDir()
	alice, bob, eve := filepath.Join(dir, "alice"), filepath.Join(dir, "bob"), filepath.Join(dir, "eve")
	for _, id := range []string{alice, bob, eve} {
		if err := keygen(id, "127.0.0.1,::1"); err != nil {
			t.Fatal(err)
		}
		if err := keygen(id, "127.0.0.1,::1"); err == nil {
			t.Fatal("overwrote existing identity")
		}
		if _, err := credentials(id, id+".pem", true); err == nil {
			t.Fatal("accepted own certificate")
		}
	}
	wrongIP := filepath.Join(dir, "wrong-ip")
	if err := keygen(wrongIP, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, client, server string
		valid                bool
	}{
		{"verified", alice, bob, true},
		{"TCP fallback", alice, bob, true},
		{"wrong IP", alice, wrongIP, false},
		{"unknown client", eve, bob, false},
		{"unknown server", alice, eve, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			pin := bob
			if test.server == wrongIP {
				pin = wrongIP
			}
			clientCfg, err := credentials(test.client, pin+".pem", false)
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
			target := l.Addr().String()
			opts := dialOptions{}
			if test.name == "TCP fallback" {
				_, port, _ := net.SplitHostPort(target)
				target = net.JoinHostPort("::1", port)
				opts.fallback = netip.MustParseAddr("127.0.0.1")
			}
			l.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
			done := make(chan error, 1)
			go func() {
				c, err := handshake(ctx, clientCfg, false, target, opts)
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
			server := tls.Server(raw, serverCfg)
			serverErr := server.HandshakeContext(ctx)
			if name := server.ConnectionState().ServerName; name != "" {
				t.Errorf("unexpected SNI %q", name)
			}
			clientErr := <-done
			if (serverErr == nil && clientErr == nil) != test.valid || ctx.Err() != nil {
				t.Fatalf("client=%v server=%v", clientErr, serverErr)
			}
		})
	}
}

func TestLiteralIP(t *testing.T) {
	for _, host := range []string{"example.com", "::", "0.0.0.0", "ff02::1", "fe80::1%en0", ""} {
		if _, err := literalIP(host); err == nil {
			t.Errorf("accepted %q", host)
		}
	}
}
