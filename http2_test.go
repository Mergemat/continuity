package continuity

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

func TestHTTP2(t *testing.T) {
	for _, scenario := range []string{"bidirectional", "padding", "cut", "silent loss", "cancel", "missing ALPN", "both lost"} {
		t.Run(scenario, func(t *testing.T) {
			proto := []string{"h2"}
			if scenario == "missing ALPN" {
				proto = nil
			}
			a, b := tlsLinks(t, proto)
			a.Timeout = 450 * time.Millisecond
			b.Timeout = a.Timeout
			a.Padding = scenario != "bidirectional"
			b.Padding = a.Padding
			left, client := endpoints(t)
			right, server := endpoints(t)
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			done := make(chan error, 2)
			go func() { done <- a.BridgeHTTP2(ctx, client, false) }()
			go func() { done <- b.BridgeHTTP2(ctx, server, true) }()
			wantError := false
			if scenario != "missing ALPN" {
				transfer(t, left, right, "first")
				transfer(t, right, left, "ok")
			}
			switch scenario {
			case "missing ALPN":
				wantError = true
			case "cancel":
				cancel()
				wantError = true
			case "cut":
				a.Primary.NetConn().(*wire).cut.Store(true)
			case "silent loss":
				a.Primary.NetConn().(*wire).drop.Store(true)
			case "both lost":
				a.Primary.NetConn().Close()
				a.Standby.NetConn().Close()
				wantError = true
			}
			if !wantError {
				transfer(t, left, right, strings.Repeat("echo!", 40000))
				left.CloseWrite()
				if rest, err := io.ReadAll(right); len(rest) != 0 || err != nil {
					t.Fatal("bad half-close", len(rest), err)
				}
				transfer(t, right, left, "final")
				right.CloseWrite()
				if rest, err := io.ReadAll(left); len(rest) != 0 || err != nil {
					t.Fatal("bad response", len(rest), err)
				}
			}
			for range 2 {
				select {
				case err := <-done:
					if (err != nil) != wantError {
						t.Fatalf("expected error %v, got %v", wantError, err)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("HTTP/2 bridge stuck")
				}
			}
		})
	}
}
