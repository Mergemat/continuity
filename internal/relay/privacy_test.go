package relay

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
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
	// Handshake metadata is visible independently of the HTTP body.
	var state tls.ConnectionState
	verify := f.client.tls.VerifyConnection
	f.client.tls.VerifyConnection = func(st tls.ConnectionState) error { state = st; return verify(st) }
	f.check(t)
	if !hybridProtocol(&state, "h2") {
		t.Fatal("unexpected TLS negotiation")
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

// Same Go runtime and IP-literal target as Flow. This is a normal HTTPS
// control, not a browser fingerprint or a prediction about a provider.
func TestHTTPControl(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	server.EnableHTTP2 = true
	offered := make(chan string, 1)
	server.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		offered <- strings.Join(h.SupportedProtos, ",")
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	r, err := server.Client().Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	t.Logf("Control TLS %x negotiated %s, offered %s, SNI present %t", r.TLS.Version, r.TLS.NegotiatedProtocol, <-offered, r.TLS.ServerName != "")
}
