// Command continuity-check tests one authenticated echo transfer. It never
// opens a tunnel or connects to a destination chosen by a remote peer.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/Mergemat/continuity"
	"github.com/Mergemat/continuity/internal/buildinfo"
	"github.com/Mergemat/continuity/internal/identity"
)

func main() {
	if buildinfo.PrintVersion("continuity-check", os.Args[1:]) {
		return
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	alternate := flag.String("alternate", "", "v2 second IP:port of the same server, other IP family, TCP and UDP")
	cutAddress := flag.Bool("cut-address", false, "v2 check only, disable both transports at the winning address")
	fallback := flag.String("fallback-ip", "", "check only, retry TCP on this IP of the other family")
	device := flag.String("interface", "", "check only, bind test sockets to this macOS interface")
	ips := flag.String("ips", "127.0.0.1,::1", "comma-separated server IPs for keygen")
	blocks := flag.Bool("blocks", false, "v2 check only, force original block downloads")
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
	if *blocks && (!*v2 || serve) {
		return errors.New("-blocks requires -v2 -mode check")
	}
	if *alternate != "" && !*v2 {
		return errors.New("-alternate requires -v2")
	}
	if *cutAddress && (serve || *alternate == "" || *cut) {
		return errors.New("-cut-address requires -v2 -alternate in check mode without -cut")
	}
	opts := dialOptions{device: *device, blocks: *blocks, alternate: *alternate, cutAddress: *cutAddress}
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
			return serveExchange(ctx, creds, *primary, *standby, *alternate)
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

func keygen(id, ips string) error { return identity.Generate(id, ips) }
func credentials(id, peer string, server bool) (*tls.Config, error) {
	cfg, _, err := identity.Load(id, []string{peer}, server)
	return cfg, err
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

func literalIP(text string) (netip.Addr, error) { return identity.LiteralIP(text) }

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
