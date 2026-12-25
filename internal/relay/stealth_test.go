package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
)

func TestStealthActiveProbeFallbackAndReplayDefense(t *testing.T) {
	// Start a local HTTPS cover site (simulating www.apple.com:443).
	cover := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "genuine-cover-site")
	}))
	defer cover.Close()
	coverAddr := cover.Listener.Addr().String()

	// Create paired device & gateway identities.
	dir := t.TempDir()
	devID, gwID := filepath.Join(dir, "device"), filepath.Join(dir, "gateway")
	for _, id := range []string{devID, gwID} {
		if err := identity.Generate(id, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	srvTLS, devPins, err := identity.Load(gwID, []string{devID + ".pem"}, true)
	if err != nil {
		t.Fatal(err)
	}
	gwPin := identity.Pin(sha256.Sum256(srvTLS.Certificates[0].Certificate[0]))

	ln := listenTest(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stealthLn := newStealthListener(ctx, ln, gwPin, coverAddr)
	defer stealthLn.Close()

	done := make(chan error, 1)
	go func() {
		done <- serveGateway(ctx, srvTLS, stealthLn, map[identity.Pin]policy{devPins[0]: {UDP: true, limit: 16}}, echoDial, nil)
	}()
	t.Cleanup(func() {
		cancel()
		stealthLn.Close()
		<-done
	})

	// 1. Unauthenticated active prober (ordinary HTTPS client) must receive
	//    the genuine cover site certificate and HTTP 200 response — zero hint of Flow.
	prober := cover.Client()
	prober.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, ln.Addr().String())
	}
	resp, err := prober.Get("https://example.com/")
	if err != nil {
		t.Fatalf("active prober failed to reach cover site: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "genuine-cover-site" {
		t.Fatalf("active prober got status=%d body=%q", resp.StatusCode, body)
	}

	// 2. Authenticated Flow client must send cover SNI ("www.apple.com"),
	//    authenticate via StealthSessionID, pass grant check, and relay traffic.
	cliTLS, gwPins, err := identity.Load(devID, []string{gwID + ".pem"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if gwPins[0] != gwPin {
		t.Fatal("gateway pin mismatch")
	}
	client, err := newFlowNative(ctx, NativeConfig{Remote: ln.Addr().String(), UDP: true}, cliTLS, gwPin, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Check(ctx); err != nil {
		t.Fatalf("authenticated stealth Flow Check failed: %v", err)
	}
	stream := startFlow(ctx, client, false)
	defer stream.Close()
	if err := roundTrip(stream, 64<<10); err != nil {
		t.Fatalf("authenticated stealth Flow relay failed: %v", err)
	}

	// 3. Replaying an identical (clientRandom, sessionID) pair must be rejected
	//    by the replay cache.
	var r32 [32]byte
	rand.Read(r32[:])
	now := time.Now()
	sid := StealthSessionID(gwPin, r32[:], now)
	cache := newStealthReplayCache()
	if !cache.verify(gwPin, r32[:], sid[:], now) {
		t.Fatal("fresh stealth token rejected")
	}
	if cache.verify(gwPin, r32[:], sid[:], now) {
		t.Fatal("replayed stealth token accepted")
	}
	if cache.verify(gwPin, r32[:], sid[:], now.Add(stealthReplayWindow+10*time.Second)) {
		t.Fatal("expired stealth token accepted")
	}
	// Wrong pin must never verify.
	var wrongPin identity.Pin
	wrongPin[0] = gwPin[0] ^ 0xff
	if cache.verify(wrongPin, r32[:], sid[:], now) {
		t.Fatal("wrong pin verified")
	}

	// 4. Verify stdlib tls.Client with stealthRand actually puts our exact
	//    StealthSessionID and cover SNI on the wire.
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		tc := tls.Client(a, &tls.Config{
			MinVersion:         tls.VersionTLS13,
			ServerName:         defaultCoverHost,
			NextProtos:         []string{"h2"},
			InsecureSkipVerify: true,
			Rand:               newStealthRand(gwPin),
		})
		_ = tc.Handshake()
	}()
	raw, cr, gotSID, ok := peekClientHello(b)
	if !ok || !bytes.Contains(raw, []byte(defaultCoverHost)) {
		t.Fatalf("ClientHello missing cover SNI %q (ok=%v len=%d)", defaultCoverHost, ok, len(raw))
	}
	if !newStealthReplayCache().verify(gwPin, cr, gotSID, time.Now()) {
		t.Fatal("wire ClientHello SessionID failed stealth verification")
	}
	_ = netip.AddrPort{}
}
