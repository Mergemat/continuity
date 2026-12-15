package relay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"continuity.local/continuity/exchange"
	"continuity.local/continuity/internal/identity"
	"continuity.local/continuity/internal/link"
)

type countingGateway struct {
	*Gateway
	starts atomic.Int32
}

func (g *countingGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if exchange.IsStart(r) && r.Header.Get("Exchange-Target") == "1.1.1.1:443" {
		g.starts.Add(1)
	}
	g.Gateway.ServeHTTP(w, r)
}

func TestLocalBridge(t *testing.T) {
	dir := t.TempDir()
	server, local, device := filepath.Join(dir, "server"), filepath.Join(dir, "local"), filepath.Join(dir, "device")
	for _, id := range []string{server, local, device} {
		if err := identity.Generate(id, "127.0.0.1,::1"); err != nil {
			t.Fatal(err)
		}
	}
	cfg, pins, err := identity.Load(server, []string{device + ".pem"}, true)
	if err != nil {
		t.Fatal(err)
	}
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "proxied")
	}))
	defer svc.Close()
	echo := localUDP(t)
	go func() {
		var buf [4096]byte
		for {
			n, src, err := echo.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			echo.WriteToUDP(buf[:n], src)
		}
	}()
	// Both literal targets are synthetic. No DNS lookup or Internet dialing.
	policy := Policy{Limit: 8, Dial: func(ctx context.Context, target string) (exchange.Endpoint, error) {
		if target != "1.1.1.1:80" && target != "1.1.1.1:443" {
			return nil, ErrDenied
		}
		return dialTCP(ctx, svc.Listener.Addr().String())
	}, DialUDP: func(target netip.AddrPort) (*net.UDPConn, error) {
		if target != testTarget {
			return nil, ErrDenied
		}
		return net.DialUDP("udp4", nil, echo.LocalAddr().(*net.UDPAddr))
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	g := NewGateway(ctx, map[identity.Pin]Policy{pins[0]: policy})
	defer g.Close()
	remote := listener(t)
	pc, err := net.ListenPacket("udp4", remote.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	b := link.Bindings{{TCP: remote, UDP: pc}}
	l := listener(t)
	c := ClientConfig{QueueStart: true, Interface: "lo0", Listen: l.Addr().String(), Remote: remote.Addr().String(), LocalIdentity: local, Identity: device, ServerCertificate: server + ".pem", SOCKS: true, UDP: true}
	bad := c
	bad.LocalIdentity = device
	if _, err := LocalLink(bad); err == nil {
		t.Fatal("reused device identity")
	}
	bad = c
	bad.Interface = "missing-test-interface"
	if _, err := LocalLink(bad); err == nil {
		t.Fatal("missing interface")
	}
	uri, err := LocalLink(c)
	if err != nil || !strings.HasPrefix(uri, "localsocks://"+c.Listen+"?pcs=") || strings.Contains(uri, dir) {
		t.Fatal("bad link", err)
	}
	exits := make(chan error, 2)
	handler := &countingGateway{Gateway: g}
	go func() { exits <- b.Serve(ctx, cfg, handler, nil) }()
	go func() { exits <- connect(ctx, c, l) }()
	defer func() {
		cancel()
		for range 2 {
			select {
			case err := <-exits:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(4 * time.Second):
				t.Error("shutdown stuck")
			}
		}
	}()
	roots := x509.NewCertPool()
	cert, err := os.ReadFile(local + ".pem")
	if err != nil || !roots.AppendCertsFromPEM(cert) {
		t.Fatal("fixture certificate")
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", c.Listen, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	conn.Write([]byte{5, 1, 0, 5, 1, 0, 1, 1, 1, 1, 1, 0, 80})
	var reply [12]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[1] != 0 || reply[3] != 0 {
		t.Fatal("TCP setup", err)
	}
	io.WriteString(conn, "GET / HTTP/1.0\r\nHost: example.test\r\n\r\n")
	result, err := io.ReadAll(conn)
	if err != nil || !strings.HasSuffix(string(result), "proxied") {
		t.Fatal("TCP response", err)
	}
	conn.Close()
	if exe := os.Getenv("CONTINUITY_TEST_DRIVER"); exe != "" {
		cmd := exec.CommandContext(ctx, exe, uri)
		out, err := cmd.CombinedOutput()
		t.Logf("driver output %s", out)
		if err != nil {
			t.Fatal(err)
		}
		if handler.starts.Load() != 1 {
			t.Fatalf("wanted one prefix open, got %d", handler.starts.Load())
		}
	}
}

func TestBoundUDPSwitch(t *testing.T) { testUDPSwitch(t, "lo0") }
