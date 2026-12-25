package relay

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/Mergemat/continuity/internal/flowwire"
	"github.com/Mergemat/continuity/internal/identity"
)

// Observe bytes on the network side of TLS. Never write a packet or key log.
type wireView struct {
	mu       sync.Mutex
	up, down bytes.Buffer
}
type observedListener struct {
	net.Listener
	view *wireView
}
type observedConn struct {
	net.Conn
	view *wireView
}

func (l observedListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	return observedConn{c, l.view}, nil
}

func (c observedConn) Read(b []byte) (int, error) {
	n, e := c.Conn.Read(b)
	c.view.mu.Lock()
	defer c.view.mu.Unlock()
	c.view.up.Write(b[:n])
	return n, e
}

func (c observedConn) Write(b []byte) (int, error) {
	n, e := c.Conn.Write(b)
	c.view.mu.Lock()
	defer c.view.mu.Unlock()
	c.view.down.Write(b[:n])
	return n, e
}

func TestWirePrivacy(t *testing.T) {
	view := new(wireView)
	f := fixtureOn(t, observedListener{listenTest(t), view}, 8, nil)
	f.check(t)
	state := f.client.flow.live.tlsState
	if !hybridProtocolTLS13(&state, "h2") || state.ServerName != defaultCoverHost {
		t.Fatalf("unexpected TLS negotiation: proto=%s sni=%q", state.NegotiatedProtocol, state.ServerName)
	}
	marker := []byte("flow-test-private-8b8903f64043")
	for _, udp := range []bool{false, true} {
		c := startFlow(t.Context(), f.client, udp)
		defer c.Close()
		if _, err := c.Write(marker); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(marker))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(marker, got) {
			t.Fatal("missing echo", err)
		}
	}
	view.mu.Lock()
	defer view.mu.Unlock()
	for _, b := range [][]byte{view.up.Bytes(), view.down.Bytes()} {
		if len(b) < 100 || b[0] != 22 {
			t.Fatal("missing TLS handshake")
		}
		for _, s := range [][]byte{marker, []byte(flowHeader), []byte(flowPath), []byte(testTarget.String()), state.PeerCertificates[0].Raw, f.client.tls.Certificates[0].Certificate[0]} {
			if bytes.Contains(b, s) {
				t.Fatal("plaintext visible outside TLS")
			}
		}
	}
	t.Logf("Flow TLS %x ALPN %s SNI present %t, %d client bytes, %d server bytes", state.Version, state.NegotiatedProtocol, state.ServerName != "", view.up.Len(), view.down.Len())
}

// Compare the public hello metadata against a normal HTTPS request made
// with this Go toolchain, the same minimum TLS version and an IP URL.
type helloFields struct {
	ciphers, versions, extensions []uint16
	groups                        []tls.CurveID
	signatures                    []tls.SignatureScheme
	protocols                     []string
	name                          string
}

func captureHello(dst chan<- helloFields) func(*tls.ClientHelloInfo) (*tls.Config, error) {
	return func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		dst <- helloFields{
			ciphers:    slices.Clone(h.CipherSuites),
			versions:   slices.Clone(h.SupportedVersions),
			extensions: slices.Clone(h.Extensions),
			groups:     slices.Clone(h.SupportedCurves),
			signatures: slices.Clone(h.SignatureSchemes),
			protocols:  slices.Clone(h.SupportedProtos),
			name:       h.ServerName,
		}
		return nil, nil
	}
}

func (v *wireView) helloSize(t *testing.T) int {
	t.Helper()
	v.mu.Lock()
	defer v.mu.Unlock()
	b := v.up.Bytes()
	if len(b) < 9 || b[0] != 22 || b[5] != 1 {
		t.Fatal("no TLS ClientHello")
	}
	size := 5 + int(binary.BigEndian.Uint16(b[3:5]))
	if size > len(b) {
		t.Fatal("incomplete TLS record")
	}
	return size
}

func TestHTTPControl(t *testing.T) {
	refWire, flowWire := new(wireView), new(wireView)
	offered := make(chan helloFields, 2)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	server.Listener = observedListener{server.Listener, refWire}
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{GetConfigForClient: captureHello(offered)}
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	client.Transport.(*http.Transport).TLSClientConfig.MinVersion = tls.VersionTLS13
	client.Transport.(*http.Transport).TLSClientConfig.ServerName = defaultCoverHost
	client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
	r, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.ProtoMajor != 2 || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
		t.Fatal("unexpected HTTPS control")
	}
	control := <-offered
	f := fixtureWithHello(t, observedListener{listenTest(t), flowWire}, 8, nil, captureHello(offered))
	f.check(t)
	flow := <-offered
	if got, want := flowWire.helloSize(t), refWire.helloSize(t); got != want {
		t.Fatalf("Flow ClientHello %d bytes, HTTPS %d", got, want)
	} else {
		t.Logf("both first TLS records were %d bytes", got)
	}
	if !reflect.DeepEqual(flow, control) {
		t.Fatalf("client metadata differs from HTTPS control: Flow %+v, control %+v", flow, control)
	}
	t.Logf("matched TLS 1.3 Go HTTPS control: %d extensions, %d groups, ALPN %v, SNI present %t", len(flow.extensions), len(flow.groups), flow.protocols, flow.name != "")
}

func TestNoHTTP1Downgrade(t *testing.T) {
	// Use a paired certificate and force a real HTTP/1.1-only TLS peer.
	dir := t.TempDir()
	for _, id := range []string{"gateway", "device"} {
		if err := identity.Generate(filepath.Join(dir, id), "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	server, _, err := identity.Load(filepath.Join(dir, "gateway"), []string{filepath.Join(dir, "device.pem")}, true)
	if err != nil {
		t.Fatal(err)
	}
	server.NextProtos = []string{"http/1.1"}
	reached := make(chan struct{}, 1)
	hs := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { reached <- struct{}{}; w.WriteHeader(204) }))
	hs.TLS = server
	hs.StartTLS()
	defer hs.Close()
	client, err := NewNative(t.Context(), NativeConfig{
		Identity:          filepath.Join(dir, "device"),
		ServerCertificate: filepath.Join(dir, "gateway.pem"),
		Remote:            hs.Listener.Addr().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Check(t.Context()); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected ALPN rejection, got %v", err)
	}
	if len(reached) != 0 || client.grant.Load() != nil {
		t.Fatal("sent HTTP data after protocol downgrade")
	}
}

func TestControlPadding(t *testing.T) {
	c := flowwire.NewCover()
	seen := map[int]bool{}
	for range 8 {
		h := make(http.Header)
		padHeaders(h, c)
		n := len(h.Get("Padding"))
		if n < 12 || n > 192 {
			t.Fatalf("invalid field size %d", n)
		}
		seen[n] = true
	}
	if len(seen) < 2 {
		t.Fatal("repeated fixed length on all exchanges")
	}
}

func TestEncryptedControlLengths(t *testing.T) {
	// Keep certificates and address constant and vary only the session.
	view := new(wireView)
	f := fixtureOn(t, observedListener{listenTest(t), view}, 8, nil)
	shapes := [2]map[string]bool{{}, {}}
	for range 8 {
		if err := f.client.Check(t.Context()); err != nil {
			t.Fatal(err)
		}
		view.mu.Lock()
		for i, b := range [][]byte{view.up.Bytes(), view.down.Bytes()} {
			var lengths []byte
			for len(b) >= 5 {
				n := 5 + int(binary.BigEndian.Uint16(b[3:5]))
				if n > len(b) {
					break
				}
				if b[0] == 23 && n != 24 {
					lengths = binary.BigEndian.AppendUint16(lengths, uint16(n))
				}
				b = b[n:]
			}
			shapes[i][string(lengths)] = true
		}
		view.up.Reset()
		view.down.Reset()
		view.mu.Unlock()
		f.client.flow.live.h.Close()
	}
	for _, set := range shapes {
		if len(set) < 3 {
			t.Fatal("repeated control sizes", len(set))
		}
	}
	t.Logf("distinct client/server record sequences %d/%d over 8 sessions", len(shapes[0]), len(shapes[1]))
}
