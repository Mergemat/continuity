package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
)

func listener(t *testing.T) *net.TCPListener {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// TCP and UDP have independent ephemeral port allocators. Only retry
// conflicts on the matching UDP port, before starting any clients.
func pairedListener(t *testing.T) (*net.TCPListener, net.PacketConn) {
	t.Helper()
	return pairedListenerAt(t, "127.0.0.1:0")
}

func pairedListenerAt(t *testing.T, address string) (*net.TCPListener, net.PacketConn) {
	t.Helper()
	addr, err := net.ResolveTCPAddr("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	for range 16 {
		tcp, err := net.ListenTCP("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tcp.Close() })
		udp, err := net.ListenPacket("udp", tcp.Addr().String())
		if err == nil {
			return tcp, udp
		}
		tcp.Close()
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal(err)
		}
	}
	t.Fatal("no shared TCP and UDP loopback port after 16 attempts")
	return nil, nil
}

func TestMultiDevice(t *testing.T) {
	dir := t.TempDir()
	ids := []string{"server", "one", "two", "unregistered"}
	for i, name := range ids {
		ids[i] = filepath.Join(dir, name)
		if err := identity.Generate(ids[i], "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	s, pc := pairedListener(t)
	defer pc.Close()
	config := ServerConfig{Identity: ids[0]}
	var bodies [2][]byte
	var hits [2]atomic.Int32
	for i := range 2 {
		data := make([]byte, (512<<10)+i)
		rand.Read(data)
		bodies[i] = data
		h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits[i].Add(1)
			w.Header().Set("Content-Length", fmt.Sprint(len(data)))
			w.Write(data)
		}))
		defer h.Close()
		config.Devices = append(config.Devices, Device{Certificate: ids[i+1] + ".pem", Upstream: h.Listener.Addr().String(), Limit: 8})
	}
	exits := make(chan error, 4)
	go func() { exits <- serve(ctx, config, link.Bindings{{TCP: s, UDP: pc}}) }()
	var addresses [3]string
	for i := range 3 {
		l := listener(t)
		addresses[i] = l.Addr().String()
		cc := ClientConfig{Identity: ids[i+1], ServerCertificate: ids[0] + ".pem", Remote: s.Addr().String()}
		go func() { exits <- connect(ctx, cc, l) }()
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 8 * time.Second}
	var calls sync.WaitGroup
	for i := range 2 {
		for range 4 {
			calls.Go(func() {
				resp, err := client.Get("http://" + addresses[i] + "/")
				if err != nil {
					t.Error(err)
					return
				}
				defer resp.Body.Close()
				data, err := io.ReadAll(resp.Body)
				if err != nil || !bytes.Equal(data, bodies[i]) {
					t.Errorf("device %d received %d bytes, %v", i, len(data), err)
				}
			})
		}
	}
	calls.Wait()
	if resp, err := client.Get("http://" + addresses[2] + "/"); err == nil {
		resp.Body.Close()
		t.Fatal("unregistered device reached service")
	}
	for i := range hits {
		if hits[i].Load() != 4 {
			t.Errorf("unexpected delivery count for %d: %d", i, hits[i].Load())
		}
	}
	cancel()
	for range 4 {
		select {
		case err := <-exits:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("shutdown stuck")
		}
	}
}

func TestWebPolicy(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "0.0.0.0", "::", "::1", "::ffff:10.0.0.1", "100.64.0.1", "169.254.169.254", "fc00::1", "2001:db8::3", "2002:7f00:1::", "64:ff9b::7f00:1", "198.18.0.1"} {
		if public(netip.MustParseAddr(host)) {
			t.Error("accepted", host)
		}
	}
	for _, target := range []string{"localhost:443", "127.0.0.1:80", "169.254.169.254:80", "[::ffff:127.0.0.1]:443", "foo.example:22", "a.b\r\n:443"} {
		if _, err := webDial(t.Context(), target); err == nil {
			t.Error("accepted", target)
		}
	}
	if !validName("example.org") || !public(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("unexpected denial")
	}
	for _, d := range []Device{{}, {Upstream: "localhost:10"}, {Web: true, Upstream: "127.0.0.1:8"}, {Web: true, Limit: 1025}, {Web: true, AutoLimit: true, Limit: 2}} {
		if _, err := d.policy(); err == nil {
			t.Error("invalid device policy accepted")
		}
	}
}

func TestSOCKS(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	b.SetDeadline(time.Now().Add(time.Second))
	done := make(chan error, 1)
	go func() {
		host, _, err := socksRequest(a, false)
		if err != nil || host != "example.org:443" {
			done <- fmt.Errorf("host %q: %v", host, err)
			return
		}
		raw := make([]byte, 3)
		_, err = io.ReadFull(a, raw)
		if err != nil || string(raw) != "app" {
			done <- fmt.Errorf("unexpected extra data %q", raw)
			return
		}
		done <- socksReply(a, 0)
	}()
	b.Write([]byte{5, 1, 0})
	var buf [10]byte
	if _, err := io.ReadFull(b, buf[:2]); err != nil || buf[0] != 5 || buf[1] != 0 {
		t.Fatal(err)
	}
	io.Copy(b, strings.NewReader("\x05\x01\x00\x03\x0bexample.org\x01\xbbapp"))
	if _, err := io.ReadFull(b, buf[:]); err != nil || buf[1] != 0 {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
