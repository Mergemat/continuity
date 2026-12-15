package main

import (
	"continuity.local/continuity/internal/relay"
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
