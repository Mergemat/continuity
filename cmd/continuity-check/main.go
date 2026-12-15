// Command continuity-check tests one authenticated echo transfer. It never
// opens a tunnel or connects to a destination chosen by a remote peer.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"continuity.local/continuity"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	fallback := flag.String("fallback-ip", "", "check only, retry TCP on this IP of the other family")
	device := flag.String("interface", "", "check only, bind test sockets to this macOS interface")
	ips := flag.String("ips", "127.0.0.1,::1", "comma-separated server IPs for keygen")
	v2 := flag.Bool("v2", false, "race HTTP/3 and HTTP/2 with independently retryable parts")
	h2 := flag.Bool("h2", false, "use HTTP/2 on both paths")
	pad := flag.Bool("pad", false, "pad interactive messages (enable on both ends)")
	mode := flag.String("mode", "", "keygen, serve or check")
	id := flag.String("id", "", "local certificate and key prefix")
	peer := flag.String("peer", "", "trusted peer certificate file")
	primary := flag.String("primary", "127.0.0.1:18443", "primary listen or dial address")
	standby := flag.String("standby", "127.0.0.1:18444", "standby listen or dial address")
	size := flag.Int("mib", 4, "MiB of random data to echo (1-256)")
	cut := flag.Bool("cut", false, "close the primary after the first echo")
	wait := flag.Duration("timeout", 5*time.Second, "path progress timeout")
	lifetime := flag.Duration("limit", 90*time.Second, "overall time limit including pairing")
	flag.Parse()
	if *id == "" {
		return errors.New("specify -id")
	}
	if *mode == "keygen" {
		return keygen(*id, *ips)
	}
	if *mode != "serve" && *mode != "check" {
		return errors.New("specify -mode keygen, serve or check")
	}
	if *size < 1 || *size > 256 || *wait <= 0 || *lifetime <= 0 || (!*v2 && *primary == *standby) {
		return errors.New("invalid size, timeout or address pair")
	}
	serve := *mode == "serve"
	creds, err := credentials(*id, *peer, serve)
	if err != nil {
		return err
	}
	opts := dialOptions{device: *device}
	if serve && (*device != "" || *fallback != "") {
		return errors.New("dial options apply to check mode only")
	}
	if *fallback != "" {
		opts.fallback, err = literalIP(*fallback)
		if err != nil {
			return err
		}
		_, p1, e1 := net.SplitHostPort(*primary)
		_, p2, e2 := net.SplitHostPort(*standby)
		if e1 != nil || e2 != nil || p1 == p2 {
			return errors.New("fallback requires two distinct ports")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), *lifetime)
	defer cancel()
	if *v2 {
		if *h2 || *pad || *fallback != "" || *wait <= 2*time.Second {
			return errors.New("v2 selects its own transports and requires timeout > 2s")
		}
		if serve {
			return serveExchange(ctx, creds, *primary, *standby)
		}
		return checkExchange(ctx, creds, *primary, *standby, opts, *wait, *size<<20, *cut)
	}
	if *h2 {
		creds.NextProtos = []string{"h2"}
	}
	pair, err := paths(ctx, creds, serve, [2]string{*primary, *standby}, opts)
	if err != nil {
		return err
	}
	pair.Timeout = *wait
	pair.Padding = *pad
	if serve {
		r, w := io.Pipe()
		if *h2 {
			return pair.BridgeHTTP2(ctx, pipeEnd{r, w}, true)
		}
		return pair.Bridge(ctx, pipeEnd{r, w})
	}
	return check(ctx, pair, *size<<20, *cut, *h2)
}

// The two endpoints generate different identities. Each peer receives
// only the other endpoint's public certificate through a trusted channel.
func keygen(id, ips string) error {
	var addresses []net.IP
	for _, text := range strings.Split(ips, ",") {
		ip, err := literalIP(strings.TrimSpace(text))
		if err != nil {
			return err
		}
		addresses = append(addresses, net.IP(ip.AsSlice()))
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	cert := &x509.Certificate{SerialNumber: serial, IPAddresses: addresses,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(7 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		return err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	save := func(path, kind string, data []byte) error {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		err = pem.Encode(f, &pem.Block{Type: kind, Bytes: data})
		return errors.Join(err, f.Close())
	}
	if err := save(id+".key", "PRIVATE KEY", raw); err != nil {
		return err
	}
	if err := save(id+".pem", "CERTIFICATE", der); err != nil {
		return err
	}
	fmt.Printf("public certificate SHA-256 %x\n", sha256.Sum256(der))
	return nil
}

func credentials(id, peer string, server bool) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(id+".pem", id+".key")
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(peer)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return nil, errors.New("expected one peer certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	if leaf.IsCA || bytes.Equal(leaf.Raw, cert.Certificate[0]) {
		return nil, errors.New("expected a distinct peer leaf certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || !leaf.Equal(state.PeerCertificates[0]) {
				return errors.New("peer certificate changed")
			}
			return nil
		}}
	if server {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = roots
	} else {
		if len(leaf.IPAddresses) == 0 {
			return nil, errors.New("server certificate requires IP SANs, regenerate with -ips")
		}
		cfg.RootCAs = roots
	}
	return cfg, nil
}

// Use two listeners so a client can use two independently routed addresses.
// This is a single-use diagnostic endpoint, never a multi-user service.
func paths(ctx context.Context, cfg *tls.Config, serve bool, addr [2]string, opts dialOptions) (continuity.Pair, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		i   int
		c   *tls.Conn
		err error
	}
	done := make(chan result, 2)
	for i, a := range addr {
		go func() {
			c, err := handshake(ctx, cfg, serve, a, opts)
			done <- result{i, c, err}
		}()
	}
	var conns [2]*tls.Conn
	var failure error
	for range 2 {
		r := <-done
		if r.err != nil && failure == nil {
			failure = r.err
			cancel()
		}
		conns[r.i] = r.c
	}
	if failure != nil {
		for _, c := range conns {
			if c != nil {
				c.NetConn().Close()
			}
		}
		return continuity.Pair{}, failure
	}
	return continuity.Pair{Primary: conns[0], Standby: conns[1]}, nil
}

func literalIP(text string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(text)
	if err != nil || ip.Zone() != "" || ip.Unmap().IsUnspecified() || ip.Unmap().IsMulticast() {
		return netip.Addr{}, errors.New("expected a unicast IP literal")
	}
	return ip.Unmap(), nil
}

func handshake(ctx context.Context, cfg *tls.Config, serve bool, addr string, opts dialOptions) (*tls.Conn, error) {
	var c *tls.Conn
	if serve {
		l, err := new(net.ListenConfig).Listen(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		defer l.Close()
		stop := context.AfterFunc(ctx, func() { l.Close() })
		defer stop()
		raw, err := l.Accept()
		if err != nil {
			return nil, err
		}
		c = tls.Server(raw, cfg)
	} else {
		// Set a verified IP independently on each path. crypto/tls omits
		// SNI for IP literals and still checks the pinned certificate's IP SAN.
		raw, ip, err := opts.connect(ctx, addr)
		if err != nil {
			return nil, err
		}
		cfg = cfg.Clone()
		cfg.ServerName = ip
		c = tls.Client(raw, cfg)
	}
	if err := c.HandshakeContext(ctx); err != nil {
		c.NetConn().Close()
		return nil, err
	}
	return c, nil
}

type pipeEnd struct {
	*io.PipeReader
	*io.PipeWriter
}

func (p pipeEnd) Close() error      { return errors.Join(p.PipeReader.Close(), p.PipeWriter.Close()) }
func (p pipeEnd) CloseWrite() error { return p.PipeWriter.Close() }

func check(ctx context.Context, pair continuity.Pair, n int, cut, h2 bool) error {
	family := func(c *tls.Conn) string {
		if c.RemoteAddr().(*net.TCPAddr).IP.To4() != nil {
			return "IPv4"
		}
		return "IPv6"
	}
	return exercise(ctx, n, cut, func(ctx context.Context, ep pipeEnd) error {
		if h2 {
			return pair.BridgeHTTP2(ctx, ep, false)
		}
		return pair.Bridge(ctx, ep)
	}, func() { pair.Primary.NetConn().Close() }, func() map[string]any {
		return map[string]any{"primaryFamily": family(pair.Primary), "standbyFamily": family(pair.Standby), "http2": h2, "padded": pair.Padding}
	})
}

func exercise(ctx context.Context, n int, cut bool, run func(context.Context, pipeEnd) error, drop func(), stats func() map[string]any) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	in, send := io.Pipe()
	receive, out := io.Pipe()
	defer send.Close()
	defer receive.Close()
	result := make(chan error, 1)
	go func() { result <- run(ctx, pipeEnd{in, out}) }()
	// Complete a round trip before fault injection.
	start := time.Now()
	if _, err := send.Write([]byte{42}); err != nil {
		cancel()
		return errors.Join(err, <-result)
	}
	var response [1]byte
	if _, err := io.ReadFull(receive, response[:]); err != nil || response[0] != 42 {
		cancel()
		return errors.Join(errors.New("initial echo failed"), err, <-result)
	}
	ping := time.Since(start)
	if cut {
		drop()
	}
	start = time.Now()
	want := sha256.New()
	sent := make(chan error, 1)
	go func() {
		_, err := io.CopyBuffer(io.MultiWriter(send, want), io.LimitReader(rand.Reader, int64(n)), make([]byte, 128<<10))
		send.CloseWithError(err)
		sent <- err
	}()
	got := sha256.New()
	count, err := io.Copy(got, io.LimitReader(receive, int64(n)+1))
	if count > int64(n) {
		cancel()
		err = errors.New("oversized echo")
	}
	receive.Close()
	if err := errors.Join(err, <-sent, <-result); err != nil {
		return err
	}
	elapsed := time.Since(start)
	if count != int64(n) || !bytes.Equal(want.Sum(nil), got.Sum(nil)) {
		return errors.New("incomplete or incorrect echo")
	}
	m := stats()
	m["verifiedBytes"] = count
	m["cutPrimary"] = cut
	m["initialEchoMs"] = ping.Milliseconds()
	m["transferMs"] = elapsed.Milliseconds()
	m["echoMbps"] = float64(n) * 8 / elapsed.Seconds() / 1e6
	return json.NewEncoder(os.Stdout).Encode(m)
}
