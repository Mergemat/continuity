package main

import (
	"github.com/Mergemat/continuity/internal/relay"
	"os"
	"path/filepath"
	"testing"
)

func TestConfiguration(t *testing.T) {
	file := filepath.Join(t.TempDir(), "local.json")
	for _, input := range []string{`{"listen":"127.0.0.1:1","socks":true,"unrecognized":1}`, `{} {}`, `{} garbage`, `{"listen":false}`} {
		if err := os.WriteFile(file, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		var cfg relay.ClientConfig
		if err := load(file, &cfg); err == nil {
			t.Fatal("accepted invalid configuration")
		}
	}
	if err := os.WriteFile(file, []byte(`{"listen":"0.0.0.0:8080","socks":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if run(t.Context(), []string{"connect", file}) == nil {
		t.Fatal("non-loopback client")
	}
	if err := relay.Serve(t.Context(), relay.ServerConfig{}); err == nil {
		t.Fatal("missing listen address")
	}
}

func TestServerUDPStatsOptIn(t *testing.T) {
	file := filepath.Join(t.TempDir(), "server.json")
	for _, tc := range []struct {
		input        string
		enabled, bad bool
	}{
		{`{}`, false, false},
		{`{"udp_stats":false}`, false, false},
		{`{"udp_stats":true}`, true, false},
		{`{"udp_stats":"true"}`, false, true},
		{`{"udp_stats":1}`, false, true},
	} {
		if err := os.WriteFile(file, []byte(tc.input), 0600); err != nil {
			t.Fatal(err)
		}
		var cfg relay.ServerConfig
		if err := load(file, &cfg); (err != nil) != tc.bad || cfg.UDPStats != tc.enabled {
			t.Errorf("parse %q got enabled=%t err=%v", tc.input, cfg.UDPStats, err)
		}
	}
}
