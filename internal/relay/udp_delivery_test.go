package relay

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
)

// Simulate a pinned gateway whose CONNECT handler disagrees with preflight.
// Pooled paths must never inherit, combine, or silently drop a delivery mode.
type deliveryFixture struct{ http.Handler }

func (deliveryFixture) SupportsDatagrams() bool { return true }

func TestUDPDeliveryEcho(t *testing.T) {
	dir := t.TempDir()
	client, server := filepath.Join(dir, "client"), filepath.Join(dir, "server")
	for _, id := range []string{client, server} {
		if err := identity.Generate(id, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	serv, _, err := identity.Load(server, []string{client + ".pem"}, true)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err := identity.Load(client, []string{server + ".pem"}, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	responses := make(chan http.Header, 1)
	handler := deliveryFixture{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case headers := <-responses:
			for name, values := range headers {
				for _, v := range values {
					w.Header().Add(name, v)
				}
			}
			w.WriteHeader(http.StatusOK)
		case <-ctx.Done():
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})}
	remote := localUDP(t)
	b := link.Bindings{{TCP: listener(t), UDP: remote}}
	done := make(chan error, 1)
	go func() { done <- b.Serve(ctx, serv, handler, nil) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	pool := newUDPPool(ctx, cfg, "")
	defer pool.close()
	pool.retry = true
	for _, tc := range []struct {
		echo         []string
		conflict, ok bool
	}{
		{nil, false, false},
		{[]string{""}, false, false},
		{[]string{repairVersion}, false, false},
		{[]string{retryVersion, retryVersion}, false, false},
		{[]string{retryVersion}, true, false},
		{[]string{retryVersion}, false, true},
	} {
		h := http.Header{repairHeader: tc.echo}
		if tc.conflict {
			h.Set(deliveryHeader, deliveryVersion)
		}
		responses <- h
		l, err := pool.open(ctx, cfg, remote.LocalAddr().String(), "", 0, "")
		if l != nil {
			l.close(false)
		}
		if tc.ok && (l == nil || err != nil || l.sender.retry == nil) || !tc.ok && (!errors.Is(err, ErrDenied) || l != nil) {
			t.Fatal("invalid selective echo handling", tc.echo)
		}
	}
	pool.retry = false
	pool.ordered = true
	responses <- http.Header{deliveryHeader: []string{deliveryVersion}}
	if l, err := pool.open(ctx, cfg, remote.LocalAddr().String(), "new", 0, ""); !errors.Is(err, ErrDenied) || l != nil {
		if l != nil {
			l.close(false)
		}
		t.Fatal("accepted ordered opening without a resumable handle")
	}
	for _, tc := range []struct {
		name            string
		ordered, repair bool
		echoed          []string
		valid           bool
	}{
		{"unsupported", true, false, nil, false},
		{"unsolicited", false, false, []string{deliveryVersion}, false},
		{"duplicate", true, false, []string{deliveryVersion, deliveryVersion}, false},
		{"combined", true, true, []string{deliveryVersion}, false},
		{"empty", true, false, []string{""}, false},
		{"unknown", true, false, []string{"stream-2"}, false},
		{"explicit", true, false, []string{deliveryVersion}, true},
		{"plain", false, false, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool.ordered = tc.ordered
			h := http.Header{}
			for _, v := range tc.echoed {
				h.Add(deliveryHeader, v)
			}
			if tc.repair {
				h.Set(repairHeader, repairVersion)
			}
			responses <- h
			l, err := pool.open(ctx, cfg, remote.LocalAddr().String(), "", 0, "")
			if l != nil {
				defer l.close(false)
			}
			if tc.valid {
				if err != nil || (l.sender.records != nil) != tc.ordered {
					t.Fatal("valid reply rejected", err)
				}
			} else if !errors.Is(err, ErrDenied) || l != nil {
				t.Fatal("unconfirmed attachment accepted", err)
			}
		})
	}
}

func TestUDPStreamConfig(t *testing.T) {
	for _, udp := range []bool{false, true} {
		_, err := NewNative(t.Context(), NativeConfig{ClientConfig: ClientConfig{UDP: udp}, UDPStream: true, UDPRepair: udp})
		if err == nil || err.Error() != "UDP stream requires UDP without repair" {
			t.Fatal("bad delivery settings", err)
		}
	}
}

func TestUDPRetryConfig(t *testing.T) {
	for _, cfg := range []NativeConfig{
		{UDPRetry: true},
		{ClientConfig: ClientConfig{UDP: true}, UDPRetry: true, UDPRepair: true},
		{ClientConfig: ClientConfig{UDP: true}, UDPRetry: true, UDPStream: true},
	} {
		if _, err := NewNative(t.Context(), cfg); err == nil || err.Error() != "UDP retry requires UDP without stream or repair" {
			t.Fatal("unusable retry options", err)
		}
	}
}
