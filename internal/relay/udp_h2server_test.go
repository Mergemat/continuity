package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
)

type h2UDPLab struct {
	*udpLab
	ctx    context.Context
	h2     *http.Transport
	url    string
	h3     *udpPool
	target *net.UDPConn
}

// Add a pinned HTTP/2 listener to the same one-slot loopback gateway.
// The fixture maps the sole permitted example destination to target.
func newH2UDPLab(t *testing.T) *h2UDPLab {
	t.Helper()
	l, p, cfg, target := startLab(t, "", 1)
	p.ordered = true
	server, _, err := identity.Load(strings.TrimSuffix(l.client.ServerCertificate, ".pem"), []string{l.client.Identity + ".pem"}, true)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(l.gateway)
	s.TLS = server
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	tr := &http.Transport{TLSClientConfig: cfg.Clone(), Protocols: new(http.Protocols)}
	tr.Protocols.SetHTTP2(true)
	t.Cleanup(tr.CloseIdleConnections)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	return &h2UDPLab{l, ctx, tr, s.URL, p, target}
}

func (l *h2UDPLab) post(t *testing.T, id, epoch string, want int) (*h2Pipe, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, l.url+udpPath, nil)
	req.Header.Set(sessionHeader, id)
	req.Header.Set(deliveryHeader, deliveryH2)
	if epoch != "" {
		req.Header.Set(epochHeader, epoch)
	}
	p, res, err := openH2Pipe(l.ctx, l.ctx, l.h2, req)
	if p != nil {
		t.Cleanup(func() { p.Close() })
	}
	if res == nil {
		t.Fatal("missing response", err)
	}
	if res.StatusCode != want {
		t.Fatalf("got status %d, want %d (%v)", res.StatusCode, want, err)
	}
	if res.ProtoMajor != 2 || res.TLS == nil || res.TLS.Version != tls.VersionTLS13 ||
		res.TLS.NegotiatedProtocol != "h2" || l.h2.TLSClientConfig.VerifyConnection(*res.TLS) != nil {
		t.Fatal("expected pinned HTTP/2 response")
	}
	if want != http.StatusOK {
		if p != nil || !errors.Is(err, ErrDenied) {
			t.Fatal("rejected association opened", err)
		}
		return nil, ""
	}
	got := res.Header.Get(sessionHeader)
	if err != nil || p == nil || !validHandle(got) || len(res.Header.Values(sessionHeader)) != 1 ||
		id != "new" && id != got || len(res.Header.Values(deliveryHeader)) != 1 || res.Header.Get(deliveryHeader) != deliveryH2 {
		t.Fatal("invalid attachment", err)
	}
	return p, got
}

func TestH2UDPGrant(t *testing.T) {
	l := newH2UDPLab(t)
	for _, tc := range []struct {
		rt                 http.RoundTripper
		host, version, udp string
		want               int
	}{
		{l.h2, l.url, deliveryH2, "1", 204},
		{l.h2, l.url, deliveryH2, "", 400},
		{l.h2, l.url, deliveryVersion, "1", 400},
		{l.h3, "https://" + l.client.Remote, deliveryH2, "1", 400},
	} {
		r, _ := http.NewRequestWithContext(l.ctx, http.MethodHead, tc.host+"/packet", nil)
		r.Header.Set(deliveryHeader, tc.version)
		if tc.udp != "" {
			r.Header.Set("Continuity-UDP", tc.udp)
		}
		res, err := tc.rt.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		v := res.Header.Values(deliveryHeader)
		granted := len(v) == 1 && v[0] == deliveryH2 && res.Header.Get("Continuity-Packet") == "1"
		if res.StatusCode != tc.want || tc.want == 204 && !granted || tc.want != 204 && len(v) != 0 {
			t.Fatalf("unexpected HTTP/%d grant for %q udp=%q: %d %v", res.ProtoMajor, tc.version, tc.udp, res.StatusCode, v)
		}
	}
	if l.session() != nil {
		t.Fatal("grant consumed a slot")
	}
}

func (l *h2UDPLab) waitReleased(t *testing.T) {
	t.Helper()
	for l.session() != nil {
		if l.ctx.Err() != nil {
			t.Fatal("retained session")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestH2UDPResume(t *testing.T) {
	l := newH2UDPLab(t)
	p, id := l.post(t, "new", "", 200)
	u := l.session()
	if u == nil {
		t.Fatal("missing session")
	}
	l.post(t, "new", "", 429)
	var buf [maxPacket]byte
	payload := bytes.Repeat([]byte{255, 0, 1, 2}, maxPayload/4)
	packet := append(udpHeader(nil, testTarget), payload...)
	deadline, _ := l.ctx.Deadline()
	l.target.SetDeadline(deadline)
	echo := func(w *recordWriter, r io.Reader) netip.AddrPort {
		t.Helper()
		if err := w.control(recordProbe, time.Second); err != nil {
			t.Fatal(err)
		}
		if kind, _, err := readRecord(r, buf[:]); err != nil || kind != recordProbe {
			t.Fatal("probe", err)
		}
		if err := w.send(packet); err != nil {
			t.Fatal(err)
		}
		n, peer, err := l.target.ReadFromUDPAddrPort(buf[:])
		if err != nil || !bytes.Equal(payload, buf[:n]) {
			t.Fatal("maximum upstream payload", n, err)
		}
		if _, err = l.target.WriteToUDPAddrPort(payload, peer); err != nil {
			t.Fatal(err)
		}
		if kind, b, err := readRecord(r, buf[:]); err != nil || kind != recordData || !bytes.Equal(packet, b) {
			t.Fatal("maximum reply", len(b), err)
		}
		return peer
	}
	peer := echo(&recordWriter{stream: p}, p)
	p.Close()
	// A transport disconnect retains the socket during the resume grace.
	for {
		u.mu.Lock()
		detached := u.active == nil && u.grace != nil
		u.mu.Unlock()
		if detached {
			break
		}
		if u.ctx.Err() != nil || l.ctx.Err() != nil {
			t.Fatal("missing grace after disconnect")
		}
		time.Sleep(time.Millisecond)
	}
	h3, err := l.h3.open(l.ctx, l.h3.cfg, l.client.Remote, id, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h3.close(false)
	h3.stream.SetDeadline(deadline)
	if h3.sender.records == nil || echo(h3.sender.records, h3.stream) != peer {
		t.Fatal("HTTP/3 replaced socket")
	}
	l.post(t, "new", "", 429)
	l.post(t, id, "1", 409)
	next, _ := l.post(t, id, "2", 200)
	w := &recordWriter{stream: next}
	if echo(w, next) != peer || l.session() != u || l.calls.Load() != 1 {
		t.Fatal("HTTP/2 replaced session or socket")
	}
	// Replacing an active HTTP/2 attachment must interrupt the previous
	// handler even while it is waiting for the next request body byte.
	last, _ := l.post(t, id, "3", 200)
	if n, err := next.Read(buf[:]); n != 0 || err == nil || l.ctx.Err() != nil {
		t.Fatal("old attachment still open", err)
	}
	final := &recordWriter{stream: last}
	if echo(final, last) != peer || l.calls.Load() != 1 {
		t.Fatal("active replacement lost socket")
	}
	if err := final.control(recordRelease, time.Second); err != nil {
		t.Fatal(err)
	}
	l.waitReleased(t)
	l.post(t, id, "4", 410)
}

func TestH2UDPInvalidRecords(t *testing.T) {
	l := newH2UDPLab(t)
	// A finite upload cannot request a bidirectional association.
	req, _ := http.NewRequestWithContext(l.ctx, http.MethodPost, l.url+udpPath, bytes.NewReader([]byte{recordProbe}))
	req.Header.Set(sessionHeader, "new")
	req.Header.Set(deliveryHeader, deliveryH2)
	res, err := l.h2.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest || l.session() != nil {
		t.Fatal("accepted fixed length body", res.StatusCode)
	}
	blocked := append(udpHeader(nil, netip.MustParseAddrPort("127.0.0.1:443")), 42)
	for _, bad := range [][]byte{{recordData, 0, 0}, append([]byte{recordData, 0, byte(len(blocked))}, blocked...)} {
		p, _ := l.post(t, "new", "", 200)
		if _, err := p.Write(append(bad, recordProbe)); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if n, err := p.Read(b[:]); n != 0 || err == nil || l.ctx.Err() != nil {
			t.Fatal("invalid record did not end request", err)
		}
		l.waitReleased(t)
		p.Close()
	}
	if l.calls.Load() != 0 {
		t.Fatal("invalid request reached destination")
	}
}
