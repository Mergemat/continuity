package relay

import (
	"context"
	"errors"
	"net"
	"net/http"
	"syscall"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/link"
)

// Force the packet grant over HTTP/3, then prove that the first CONNECT
// runs on that exact transport. No second handshake, no preflight slot.
func TestUDPPreflightReuse(t *testing.T) {
	l, p, cfg, _ := startLab(t, "v6", 1)
	l.v6.mute.Store(true)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	d := &net.Dialer{Control: func(network, _ string, _ syscall.RawConn) error {
		if network == "udp6" || network == "udp4" {
			return nil
		}
		return errors.New("no TCP")
	}}
	paths, err := link.NewPool(ctx, cfg, d, l.client.Remote, l.client.Remote, l.client.AlternateRemote)
	if err != nil {
		t.Fatal(err)
	}
	defer paths.Close()
	grant, err := paths.CheckPacket(ctx, true, false, p)
	if err != nil || grant.UDP.Has(3478) {
		t.Fatal("wrong grant", err)
	}
	if l.session() != nil {
		t.Fatal("preflight allocated a gateway slot")
	}
	p.mu.Lock()
	cached := p.paths[l.client.AlternateRemote]
	warm := p.warm(l.client.AlternateRemote)
	p.mu.Unlock()
	if !warm || cached == nil {
		t.Fatal("missing warm transport")
	}
	stats := udpStats{started: time.Now()}
	first, err := stats.open(ctx, cfg, l.client, p)
	if err != nil {
		t.Fatal(err)
	}
	defer first.close(false)
	if !stats.initialAlternate || first.path != cached || first.conn != cached.conn {
		t.Fatal("preflight path was discarded")
	}
	if _, err := paths.CheckPacket(ctx, true, false, p); err != nil {
		t.Fatal(err)
	}
	if first.conn.Context().Err() != nil || l.session() == nil {
		t.Fatal("second check closed an active stream")
	}
	for _, path := range []string{"/udp", "/packet?foo=1", "/unknown"} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+l.client.Remote+path, nil)
		if _, err := p.RoundTrip(req); !errors.Is(err, ErrDenied) {
			t.Fatal("unexpected probe", path, err)
		}
	}
}

func TestUDPSinglePreflightNoRetryOnDenial(t *testing.T) {
	l, p, cfg, _ := startLab(t, "v6", 1)
	client := l.client
	client.AlternateRemote = ""
	s := udpStats{started: time.Now()}
	first, err := s.open(t.Context(), cfg, client, p)
	if err != nil {
		t.Fatal(err)
	}
	defer first.close(false)
	if !s.resumable || s.initialAlternate || s.setupFailure != "" {
		t.Fatal("bad initial setup", s)
	}
	denied := udpStats{started: time.Now()}
	if _, err = denied.open(t.Context(), cfg, client, p); !errors.Is(err, ErrDenied) || denied.openRetry || denied.setupFailure != "denied" {
		t.Fatal("denial handling", denied, err)
	}
	if l.v4.writes.Load() != 0 {
		t.Fatal("unexpected alternate")
	}
}
func TestUDPFailureSummary(t *testing.T) {
	for err, want := range map[error]string{
		nil: "", context.DeadlineExceeded: "timeout", context.Canceled: "canceled", ErrDenied: "denied",
		&net.OpError{Op: "dial", Addr: &net.UDPAddr{Port: 4242}, Err: errors.New("private")}: "transport",
	} {
		if got := udpFailure(err); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// Lose the reply on a warmed connection. Retrying the same address
// must recover the admitted session under its original quota slot.
func TestUDPSingleLostAdmission(t *testing.T) {
	lab, p, cfg, _ := startLab(t, "v6", 1)
	client := lab.client
	client.AlternateRemote = ""
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	old, err := p.acquire(ctx, client.Remote)
	if err != nil {
		t.Fatal(err)
	}
	lab.v6.dropReplies.Store(true)
	s := udpStats{started: time.Now()}
	var link *udpLink
	done := make(chan struct{})
	go func() {
		defer close(done)
		link, err = s.open(ctx, cfg, client, p)
	}()
	var original *udpSession
	for original == nil && time.Since(s.started) < 400*time.Millisecond {
		original = lab.session()
		time.Sleep(time.Millisecond)
	}
	old.conn.CloseWithError(0, "")
	lab.v6.dropReplies.Store(false)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	defer link.close(false)
	if original == nil || original != lab.session() || link.conn == old.conn || link.remote != client.Remote ||
		!s.openRetry || s.retryCause == "" || s.setupFailure != "" || !s.resumable || s.alternate {
		t.Fatal("single-address recovery failed", s)
	}
}
