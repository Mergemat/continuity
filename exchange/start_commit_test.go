package exchange

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAdaptiveCommittedOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	payload := make([]byte, 2*flowCredit+513)
	rand.Read(payload)
	service := &memory{src: bytes.NewReader(payload)}
	session := NewSession(ctx, service)
	defer session.Close()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TLS = testState()
		if r.Header.Get("Exchange-Target") == "example.test:443" {
			w.Header().Set("Exchange-Connected", "1")
		}
		session.ServeHTTP(w, r)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	var starts, replays atomic.Int32
	tr := server.Client().Transport
	route := Path{Address: server.Listener.Addr().String(), Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == "PUT" && strings.HasSuffix(r.URL.Path, "/0") {
			replays.Add(1)
		}
		res, err := tr.RoundTrip(r)
		if !IsStart(r) || err != nil || res.StatusCode != 200 {
			return res, err
		}
		// The session has accepted part zero, but its 200 never reaches the client.
		starts.Add(1)
		<-r.Context().Done()
		res.Body.Close()
		return nil, r.Context().Err()
	})}
	c := NewClient([2]Path{route, route}, 2*time.Second)
	c.History = new(PathHistory)
	c.Stall = 1200 * time.Millisecond
	c.rememberStart(0)
	ep := &memory{src: bytes.NewReader(payload[MaxPrefix:])}
	if err := c.ConnectPrefix(ctx, ep, "example.test:443", payload[:MaxPrefix]); err != nil {
		t.Fatal(err)
	}
	session.Close()
	if !bytes.Equal(payload, service.dst.Bytes()) || !bytes.Equal(payload, ep.dst.Bytes()) {
		t.Fatal("lost or duplicated bytes", service.dst.Len(), ep.dst.Len())
	}
	_, retries := c.Counts()
	if starts.Load() != 1 || replays.Load() != 1 || c.StartedWithPrefix() || c.Stalls() != 1 || retries != 1 {
		t.Fatalf("starts=%d replays=%d accepted=%v stalls=%d retries=%d", starts.Load(), replays.Load(), c.StartedWithPrefix(), c.Stalls(), retries)
	}
	t.Logf("payload=%d origin=%d application=%d replays=%d stalls=%d", len(payload), service.dst.Len(), ep.dst.Len(), replays.Load(), c.Stalls())
}
