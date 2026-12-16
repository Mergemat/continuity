package continuity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Test both actual TCP and TLS framing. Faults take effect only after
// the two peers have completed their handshakes.
type wire struct {
	holdClose atomic.Bool
	net.Conn
	drop atomic.Bool
	cut  atomic.Bool
}

func (w *wire) Close() error {
	if w.holdClose.Load() {
		return nil
	}
	return w.Conn.Close()
}

func (w *wire) Write(b []byte) (int, error) {
	if w.drop.Load() {
		return len(b), nil
	}
	if w.cut.Load() && len(b) > 512 {
		n, _ := w.Conn.Write(b[:256])
		w.Conn.Close()
		return n, io.ErrClosedPipe
	}
	return w.Conn.Write(b)
}

func identity(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"test.local"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, roots
}

func links(t *testing.T) (Pair, Pair) { t.Helper(); return tlsLinks(t, nil) }
func tlsLinks(t *testing.T, alpn []string) (Pair, Pair) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return pairedLinks(t, alpn, func() (net.Conn, net.Conn) {
		a, err := net.DialTimeout("tcp4", l.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		b, err := l.Accept()
		if err != nil {
			a.Close()
			t.Fatal(err)
		}
		return a, b
	})
}
func pairedLinks(t *testing.T, alpn []string, open func() (net.Conn, net.Conn)) (Pair, Pair) {
	t.Helper()
	serverCert, serverRoots := identity(t)
	clientCert, clientRoots := identity(t)
	serverConfig := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientCAs: clientRoots, ClientAuth: tls.RequireAndVerifyClientCert, SessionTicketsDisabled: true}
	clientConfig := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{clientCert}, RootCAs: serverRoots, ServerName: "test.local"}
	serverConfig.NextProtos = alpn
	clientConfig.NextProtos = alpn
	makeLink := func() (*tls.Conn, *tls.Conn) {
		a, b := open()
		t.Cleanup(func() { a.Close(); b.Close() })
		client := tls.Client(&wire{Conn: a}, clientConfig)
		server := tls.Server(&wire{Conn: b}, serverConfig)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		started := make(chan error, 1)
		go func() { started <- server.HandshakeContext(ctx) }()
		if err := client.HandshakeContext(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-started; err != nil {
			t.Fatal(err)
		}
		return client, server
	}
	a, b := makeLink()
	c, d := makeLink()
	return Pair{Primary: a, Standby: c, Timeout: 500 * time.Millisecond}, Pair{Primary: b, Standby: d, Timeout: 500 * time.Millisecond}
}

func TestContinuity(t *testing.T) {
	for _, scenario := range []string{"healthy", "interrupted TLS record", "missing acknowledgement", "unreachable primary", "lost final ack", "empty"} {
		t.Run(scenario, func(t *testing.T) {
			tx, rx := links(t)
			data := make([]byte, 2<<20)
			if _, err := rand.Read(data); err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "interrupted TLS record":
				tx.Primary.NetConn().(*wire).cut.Store(true)
			case "missing acknowledgement":
				rx.Primary.NetConn().(*wire).drop.Store(true)
			case "unreachable primary":
				tx.Primary.NetConn().(*wire).holdClose.Store(true)
				tx.Primary.NetConn().(*wire).drop.Store(true)
			case "lost final ack":
				data = nil
				rx.Primary.NetConn().(*wire).drop.Store(true)
			case "empty":
				data = nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var dst bytes.Buffer
			done := make(chan error, 1)
			go func() { done <- rx.Receive(ctx, &dst) }()
			start := time.Now()
			sendErr := tx.Send(bytes.NewReader(data))
			if sendErr != nil {
				cancel()
			}
			if receiveErr := <-done; sendErr != nil || receiveErr != nil {
				t.Fatalf("send=%v receive=%v", sendErr, receiveErr)
			}
			if !bytes.Equal(dst.Bytes(), data) {
				t.Fatalf("payload mismatch: received %d of %d bytes", dst.Len(), len(data))
			}
			t.Logf("verified %d bytes in %v", len(data), time.Since(start))
		})
	}
}

func TestRejectMismatchedIdentity(t *testing.T) {
	a, _ := links(t)
	b, _ := links(t)
	a.Standby = b.Standby
	if _, err := a.binding(); !errors.Is(err, errIdentity) {
		t.Fatalf("wrong peer accepted: %v", err)
	}
}

func TestRejectCrossedPaths(t *testing.T) {
	tx, rx := links(t)
	rx.Primary, rx.Standby = rx.Standby, rx.Primary
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	var dst bytes.Buffer
	go func() { done <- rx.Receive(ctx, &dst) }()
	if err := tx.Send(bytes.NewReader([]byte("private"))); err == nil {
		t.Fatal("wrong pairing succeeded")
	}
	if err := <-done; err == nil || dst.Len() != 0 || ctx.Err() != nil {
		t.Fatalf("unexpected result: %v, bytes %d", err, dst.Len())
	}
}

func TestBothUnavailable(t *testing.T) {
	tx, rx := links(t)
	rx.close()
	if err := tx.Send(bytes.NewReader([]byte("fail"))); err == nil {
		t.Fatal("acknowledged on dead paths")
	}
}

func TestCancelIdleReceiver(t *testing.T) {
	_, rx := links(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := rx.Receive(ctx, io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation: %v", err)
	}
}

func TestInvalidLength(t *testing.T) {
	tx, rx := links(t)
	proof, err := tx.binding()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- rx.Receive(ctx, io.Discard) }()
	var h [12]byte
	binary.BigEndian.PutUint64(h[:8], 1)
	binary.BigEndian.PutUint32(h[8:], blockSize+1)
	tx.Standby.NetConn().Close()
	if _, err := tx.Primary.Write(append(proof, h[:]...)); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil || ctx.Err() != nil {
		t.Fatalf("expected immediate rejection: %v", err)
	}
}

// Lose the return path after the replay window has wrapped. The receiver
// has committed data that the sender cannot know was delivered.
type loseAcks struct {
	bytes.Buffer
	after int
	path  *wire
}

func (w *loseAcks) Write(b []byte) (int, error) {
	n, err := w.Buffer.Write(b)
	if w.Len() >= w.after {
		w.path.drop.Store(true)
	}
	return n, err
}

func TestLossAfterWindowWrap(t *testing.T) {
	tx, rx := links(t)
	data := make([]byte, 3*window*blockSize+17)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	dst := loseAcks{after: (window + 3) * blockSize, path: rx.Primary.NetConn().(*wire)}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- rx.Receive(ctx, &dst) }()
	if err := tx.Send(bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, dst.Bytes()) {
		t.Fatal("duplicate or missing bytes across window boundary")
	}
}

func TestCommitRejectsReplays(t *testing.T) {
	var out bytes.Buffer
	s := sink{next: 1, dst: &out}
	if err := s.commit(1, []byte("a")); err != nil {
		t.Fatal(err)
	}
	if err := s.commit(1, []byte("a")); err != nil {
		t.Fatal(err)
	}
	if s.commit(1, []byte("b")) == nil || s.commit(3, nil) == nil || s.commit(0, nil) == nil {
		t.Fatal("conflict or gap accepted")
	}
	if err := s.commit(2, nil); err != nil {
		t.Fatal(err)
	}
	if s.commit(3, []byte("b")) == nil || out.String() != "a" {
		t.Fatal("write after end of stream")
	}
}

type shortSink struct{ calls int }

func (w *shortSink) Write(b []byte) (int, error) { w.calls++; return len(b) - 1, nil }

func TestPartialLocalWriteIsTerminal(t *testing.T) {
	out := &shortSink{}
	s := sink{next: 1, dst: out}
	for range 2 {
		if !errors.Is(s.commit(1, []byte("payload")), io.ErrShortWrite) {
			t.Fatal("expected a short write")
		}
	}
	if out.calls != 1 {
		t.Fatal("retried a partial write")
	}
}
