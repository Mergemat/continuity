package relay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
)

func TestBorrowGrant(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte("synthetic")}
	p, err := (Device{Web: true, UDP: true}).policy()
	if err != nil {
		t.Fatal(err)
	}
	gw := NewGateway(t.Context(), map[identity.Pin]Policy{sha256.Sum256(cert.Raw): p})
	defer gw.Close()
	for _, tc := range []struct {
		name                   string
		offers                 []string
		stream, verified, want bool
	}{
		{"offered", []string{openingVersion}, true, true, true},
		{"ordinary", []string{openingVersion}, false, true, false},
		{"missing", nil, true, true, false},
		{"wrong", []string{"first-2"}, true, true, false},
		{"duplicate", []string{openingVersion, openingVersion}, true, true, false},
		{"unauthenticated", []string{openingVersion}, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodHead, "https://localhost/packet", nil)
			r.ProtoMajor = 3
			r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true, NegotiatedProtocol: "h3", PeerCertificates: []*x509.Certificate{cert}}
			if tc.verified {
				r.TLS.VerifiedChains = [][]*x509.Certificate{{cert}}
			}
			r.Header.Set("Continuity-UDP", "1")
			if tc.stream {
				r.Header.Set(deliveryHeader, deliveryVersion)
			}
			for _, offer := range tc.offers {
				r.Header.Add(openingHeader, offer)
			}
			w := httptest.NewRecorder()
			gw.ServeHTTP(w, r)
			res := w.Result()
			defer res.Body.Close()
			res.ProtoMajor = 3
			res.TLS = r.TLS
			res.Request = r
			if _, ok := exchange.HTTP3Opening(res); exactOpening(res.Header) != tc.want || ok != tc.want {
				t.Fatal("unexpected capability")
			}
			if !tc.want {
				return
			}
			for _, mutate := range []func(r *http.Response){
				func(r *http.Response) { r.TLS = nil },
				func(r *http.Response) { r.TLS.NegotiatedProtocol = "h2" },
				func(r *http.Response) { r.TLS.VerifiedChains = [][]*x509.Certificate{{}} },
				func(r *http.Response) { r.Request = nil },
				func(r *http.Response) { r.Request.Host = "other.invalid" },
				func(r *http.Response) { r.Request.Method = http.MethodGet },
				func(r *http.Response) { r.Request.URL.Path = "/other" },
				func(r *http.Response) { r.Request.Header.Del(openingHeader) },
				func(r *http.Response) { r.Header.Add(openingHeader, openingVersion) },
				func(r *http.Response) { r.Header.Add("Continuity-Packet", "1") },
				func(r *http.Response) { r.TLS.VerifiedChains = nil },
				func(r *http.Response) { r.TLS.Version = tls.VersionTLS12 },
				func(r *http.Response) { r.TLS.HandshakeComplete = false },
				func(r *http.Response) { r.ProtoMajor = 2 },
				func(r *http.Response) { r.StatusCode = 403 },
				func(r *http.Response) { r.Header.Del("Exchange-Start") },
				func(r *http.Response) { r.Header.Del("Exchange-Download") },
				func(r *http.Response) { r.Header.Add("Exchange-Start", "prefix-1") },
			} {
				trial := *res
				trial.Header = res.Header.Clone()
				trial.Request = r.Clone(t.Context())
				conn := *res.TLS
				trial.TLS = &conn
				mutate(&trial)
				if _, ok := exchange.HTTP3Opening(&trial); ok {
					t.Fatal("invalid grant accepted")
				}
			}
		})
	}
}

// Only the UDP packet listener exists for these tests. Refuse all TCP
// dials before dialing a port that could belong to another local service.
func checkedH3(t *testing.T, managed bool) (*Native, *udpLab) {
	t.Helper()
	l, p, cfg, _ := startLab(t, "v4", 2)
	d := &net.Dialer{Control: func(network, address string, _ syscall.RawConn) error {
		if strings.HasPrefix(network, "tcp") {
			return ErrDenied
		}
		return nil
	}}
	remote := l.client.Remote
	pool, err := link.NewPool(t.Context(), cfg, d, remote, remote, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	p.ordered, p.pinned = true, pool
	n := &Native{pool: pool, udp: p, managed: managed, config: l.client, tls: cfg}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for range 2 {
		if err := n.Check(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if l.calls.Load() != 0 || l.session() != nil {
		t.Fatal("a check contacted a destination")
	}
	if p.canLend() != managed {
		t.Fatalf("misclassified managed=%v", managed)
	}
	return n, l
}

func TestManagedH3OpeningExclusive(t *testing.T) {
	n, _ := checkedH3(t, true)
	p := n.udp
	const N = 10
	done := make(chan func(), N)
	barrier := make(chan struct{})
	for range N {
		go func() {
			<-barrier
			c := n.pool.Client(time.Second)
			release := p.lend(c)
			if _, v := c.StartPath(); v != (release != nil) {
				t.Error("opening leaked")
			}
			done <- release
		}()
	}
	close(barrier)
	var winner func()
	for range N {
		if f := <-done; f != nil {
			if winner != nil {
				t.Fatal("parallel loans")
			}
			winner = f
		}
	}
	if winner == nil || p.canLend() {
		t.Fatal("no winner or double grant")
	}
	winner()
	if !p.canLend() {
		t.Fatal("loan never returned")
	}
	p.mu.Lock()
	old := p.opening.until
	p.opening.until = time.Now().Add(-time.Second)
	p.mu.Unlock()
	if p.canLend() {
		t.Fatal("expired offer")
	}
	p.mu.Lock()
	p.opening.until = old
	p.mu.Unlock()
	f := p.lend(n.pool.Client(time.Second))
	if f == nil {
		t.Fatal("lost eligible second flow")
	}
	winner()
	p.mu.Lock()
	active := p.opening.active
	p.mu.Unlock()
	if active == nil {
		t.Fatal("stale release interrupted a new flow")
	}
	f()
	if p.canLend() {
		t.Fatal("third loan")
	}
	if _, warm := n.pool.Client(time.Second).StartPath(); warm {
		t.Fatal("pool seeded by grant alone")
	}
}

func TestManagedH3OpeningScope(t *testing.T) {
	t.Run("standalone", func(t *testing.T) {
		n, _ := checkedH3(t, false)
		if n.udp.lend(n.pool.Client(time.Second)) != nil {
			t.Fatal("standalone borrowed the carrier")
		}
	})
	for _, want := range []string{"retired", "association", "canceled owner", "replaced check", "declined grant", "expired before use"} {
		t.Run(want, func(t *testing.T) {
			n, _ := checkedH3(t, true)
			p := n.udp
			p.mu.Lock()
			path, addr := p.opening.path, p.preferred
			p.mu.Unlock()
			switch want {
			case "retired":
				p.retire(addr, path)
			case "association":
				p.mu.Lock()
				p.stopLending()
				p.mu.Unlock()
			case "canceled owner":
				p.close()
			case "replaced check":
				p.mu.Lock()
				(&openingProbe{pool: p, seen: map[string]checkedOpening{addr: {path: path}}}).accept(link.PacketPath{Address: addr, H2: true})
				p.mu.Unlock()
			case "declined grant":
				p.mu.Lock()
				(&openingProbe{pool: p}).accept(link.PacketPath{Address: addr})
				p.mu.Unlock()
			case "expired before use":
				p.mu.Lock()
				p.opening.until = time.Now().Add(-time.Second)
				p.mu.Unlock()
			}
			if p.canLend() || p.lend(n.pool.Client(time.Second)) != nil {
				t.Fatal("stale opening allowed")
			}
		})
	}
}

// One fresh request stream can consume a valid opening. An ordered UDP
// association must start on a different connection if this flow is busy.
func TestManagedH3OpeningOverlap(t *testing.T) {
	n, l := checkedH3(t, true)
	p := n.udp
	c := n.pool.Client(3 * time.Second)
	done := p.lend(c)
	if done == nil {
		t.Fatal("no eligible transport")
	}
	defer done()
	p.mu.Lock()
	old := p.opening.active.path
	p.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	cfg := l.client
	cfg.AlternateRemote = ""
	stats := udpStats{started: time.Now()}
	session, err := stats.open(ctx, n.tls, cfg, p)
	if err != nil {
		t.Fatal(err)
	}
	defer session.close(false)
	if session.conn == nil || session.conn == old.conn || old.conn.Context().Err() != nil || p.canLend() {
		t.Fatal("admission mixed, interrupted or reused the active transport")
	}
	if _, ok := c.StartPath(); !ok {
		t.Fatal("in-progress opening was lost")
	}
}

// Lose the HTTP/3 connection after the target accepted the opening data.
// The cursor can be recovered on a fresh connection to the same gateway,
// without asking the application to reconnect or repeating its request.
func TestManagedH3OpeningResume(t *testing.T) {
	n, lab := checkedH3(t, true)
	origin, local := listener(t), listener(t)
	lab.tcpTarget.Store(origin.Addr().(*net.TCPAddr))
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	connect := func(l *net.TCPListener) *net.TCPConn {
		t.Helper()
		if err := l.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		c, err := l.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		if err := c.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		return c
	}
	app, err := net.DialTCP("tcp4", nil, local.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	if err := app.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	stream := connect(local)
	request := []byte("synthetic request")
	if _, err := app.Write(request); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); defer stream.Close(); n.TCP(ctx, stream, testTarget) }()
	read := func(c net.Conn, data []byte) {
		t.Helper()
		b := make([]byte, len(data))
		if _, err := io.ReadFull(c, b); err != nil || !bytes.Equal(data, b) {
			t.Fatalf("read of %d bytes failed or corrupted: %v", len(b), err)
		}
	}
	server := connect(origin)
	read(server, request)
	first := bytes.Repeat([]byte("early"), 1000)
	if _, err := server.Write(first); err != nil {
		t.Fatal(err)
	}
	read(app, first)
	n.udp.mu.Lock()
	active := n.udp.opening.active
	n.udp.mu.Unlock()
	if active == nil || !active.Borrowing() {
		t.Fatal("check did not supply an authenticated opening")
	}
	if err := active.path.conn.CloseWithError(0, "test"); err != nil {
		t.Fatal(err)
	}
	tail := bytes.Repeat([]byte("after replacement"), 8192)
	sent := make(chan error, 1)
	go func() {
		_, err := server.Write(tail)
		if err == nil {
			err = server.CloseWrite()
		}
		sent <- err
	}()
	read(app, tail)
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	if err := app.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	for _, side := range []net.Conn{server, app} {
		var b [1]byte
		if n, err := side.Read(b[:]); n != 0 || err != io.EOF {
			t.Fatalf("extra bytes or missing half-close: %d %v", n, err)
		}
	}
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-done:
	}
	if lab.tcpCalls.Load() != 1 || lab.calls.Load() != 0 || n.udp.canLend() {
		t.Fatal("redialed a target or reused retired transport")
	}
}

func TestCanceledCreditKeepsOpening(t *testing.T) {
	n, _ := checkedH3(t, true)
	p := n.udp
	f := p.lend(n.pool.Client(time.Second))
	if f == nil {
		t.Fatal("no opening")
	}
	defer f()
	p.mu.Lock()
	tr := p.opening.active
	p.mu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+tr.address+"/id/flow/262144", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := tr.RoundTrip(req); err == nil {
		res.Body.Close()
		t.Fatal("canceled credit succeeded")
	}
	if !tr.Borrowing() {
		t.Fatal("final local credit cancellation retired the opening")
	}
	f()
	if !p.canLend() {
		t.Fatal("cancellation discarded the next valid opening")
	}
}

// A complete exchange grants exactly one more use, including after
// the two initial offers are exhausted. An incomplete exchange cannot.
type receivedBody struct{ bytes.Buffer }

func (*receivedBody) Read([]byte) (int, error) { return 0, io.EOF }
func (*receivedBody) CloseWrite() error        { return nil }
func (*receivedBody) Close() error             { return nil }

func TestManagedH3OpeningRenewal(t *testing.T) {
	n, lab := checkedH3(t, true)
	origin := listener(t)
	lab.tcpTarget.Store(origin.Addr().(*net.TCPAddr))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := origin.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	p := n.udp
	p.mu.Lock()
	path := p.opening.path
	p.mu.Unlock()
	data := bytes.Repeat([]byte("test"), 320<<10)
	for i := range 3 {
		c := n.pool.Client(5 * time.Second)
		c.PreferH2 = true
		release := p.lend(c)
		if release == nil {
			t.Fatalf("opening %d was unavailable", i)
		}
		var ep receivedBody
		done := make(chan error, 1)
		go func() { done <- c.ConnectPrefix(ctx, &ep, testTarget.String(), []byte{byte(i)}) }()
		conn, err := origin.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(conn)
		if err != nil || !bytes.Equal(got, []byte{byte(i)}) {
			t.Fatalf("request %d: %x %v", i, got, err)
		}
		if _, err = conn.Write(data); err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if err := <-done; err != nil || !bytes.Equal(ep.Bytes(), data) {
			t.Fatalf("response %d: %d bytes, %v", i, ep.Len(), err)
		}
		release()
		p.mu.Lock()
		renewed := p.opening.path == path && p.opening.used == 1 && p.mayLend()
		p.mu.Unlock()
		if !renewed {
			t.Fatalf("lost grant after healthy delivery %d", i)
		}
	}
	release := p.lend(n.pool.Client(time.Second))
	if release == nil {
		t.Fatal("missing renewal")
	}
	release()
	if p.canLend() || lab.tcpCalls.Load() != 3 {
		t.Fatal("extra grant or target dial")
	}
}
