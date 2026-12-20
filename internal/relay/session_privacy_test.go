package relay

import (
	"bytes"
	"net/http"
	"sync"
	"testing"
)

// Only the synthetic loopback test opts in to capturing encrypted bytes.
// Do not persist them or print them in a test failure.
type sessionTrace struct {
	mu             sync.Mutex
	request, reply bytes.Buffer
}

func (w *sessionTrace) record(upload bool, b []byte) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if upload {
		w.request.Write(b)
	} else {
		w.reply.Write(b)
	}
}

func TestSessionWirePrivacy(t *testing.T) {
	const message = "synthetic application marker for the session privacy test"
	checked := make(chan bool, 1)
	lab := sessionFixture(t, nil, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			good := hybridHandshake(r.TLS) && r.TLS.HandshakeComplete && r.TLS.ServerName == "" && len(r.TLS.PeerCertificates) == 1 && r.Header.Get(muxHeader) == muxVersion
			select {
			case checked <- good:
			default:
			}
			h.ServeHTTP(w, r)
		})
	})
	trace := new(sessionTrace)
	lab.meter.inspect.Store(trace)
	n := lab.client(t)
	sessionCheck(t, n)
	if !<-checked {
		t.Fatal("expected a verified hybrid TLS connection to a literal IP")
	}
	for _, udp := range []bool{false, true} {
		if err := echoSession(t.Context(), n, []byte(message), udp); err != nil {
			t.Fatal(err)
		}
	}
	trace.mu.Lock()
	defer trace.mu.Unlock()
	lab.gateway.mu.Lock()
	defer lab.gateway.mu.Unlock()
	if len(lab.gateway.sessions) != 1 {
		t.Fatal("expected a single live handle")
	}
	markers := []string{message, muxHeader, handleHeader, receiptHeader, attemptHeader, "Continuity-Ports", "Continuity-UDP", "application/octet-stream", muxPath}
	for k := range lab.gateway.sessions {
		markers = append(markers, k.id)
	}
	for _, b := range [][]byte{trace.request.Bytes(), trace.reply.Bytes()} {
		if len(b) < len(message) {
			t.Fatal("missing encrypted traffic")
		}
		for _, marker := range markers {
			if bytes.Contains(b, []byte(marker)) || bytes.Contains(b, bytes.ToLower([]byte(marker))) {
				t.Fatal("session marker appeared outside TLS")
			}
		}
	}
	if lab.meter.packets.Load() != 0 || lab.meter.tcp.Load() != 1 {
		t.Fatal("unexpected extra connection")
	}
}
