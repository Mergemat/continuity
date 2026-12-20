package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
	"github.com/Mergemat/continuity/internal/packet"
	"github.com/Mergemat/continuity/internal/ports"
	"github.com/Mergemat/continuity/internal/relay"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

func TestCoreChild(t *testing.T) {
	file := os.Getenv("CONTINUITY_CHILD_CONFIG")
	if file == "" {
		t.Skip("child only")
	}
	os.Args = []string{"continuity-core", file}
	main()
}

// Two distinct IP stacks communicate over real datagram descriptors.
// Only the two loopback echo fixtures ever receive a network dial.
func TestPacketProcess(t *testing.T)         { testPacketProcess(t, false, false, false) }
func TestExtendedPacketProcess(t *testing.T) { testPacketProcess(t, true, false, false) }

func TestFailoverPacketProcess(t *testing.T) { testPacketProcess(t, true, true, false) }

func TestSessionPacketProcess(t *testing.T)         { testPacketProcess(t, false, false, true) }
func TestExtendedSessionPacketProcess(t *testing.T) { testPacketProcess(t, true, false, true) }

func testPacketProcess(t *testing.T, extended, failover, single bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	tmp := t.TempDir()
	server, client := filepath.Join(tmp, "server"), filepath.Join(tmp, "client")
	for _, k := range []string{server, client} {
		if err := identity.Generate(k, "127.0.0.1,::1"); err != nil {
			t.Fatal(err)
		}
	}
	cfg, pins, err := identity.Load(server, []string{client + ".pem"}, true)
	if err != nil {
		t.Fatal(err)
	}
	echo, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	packetEcho, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer packetEcho.Close()
	go func() {
		var b [2048]byte
		for {
			n, from, err := packetEcho.ReadFromUDP(b[:])
			if err != nil {
				return
			}
			packetEcho.WriteToUDP(b[:n], from)
		}
	}()
	allowed := map[string]bool{"1.1.1.1:443": true, "[2606:4700:4700::1111]:443": true}
	var grant ports.Grant
	if extended {
		grant, err = ports.Parse("22,8443", "3478-3481")
		if err != nil {
			t.Fatal(err)
		}
		for _, target := range []string{"1.1.1.1:22", "[2606:4700:4700::1111]:8443", "1.1.1.1:3478", "[2606:4700:4700::1111]:3481"} {
			allowed[target] = true
		}
	}
	var dials atomic.Int64
	policy := relay.Policy{Extra: grant, Web: true, Limit: 12, Dial: func(ctx context.Context, dst string) (exchange.Endpoint, error) {
		if !allowed[dst] {
			return nil, relay.ErrDenied
		}
		dials.Add(1)
		return net.DialTCP("tcp4", nil, echo.Addr().(*net.TCPAddr))
	}, DialUDP: func(dst netip.AddrPort) (*net.UDPConn, error) {
		if !allowed[dst.String()] {
			return nil, relay.ErrDenied
		}
		return net.DialUDP("udp4", nil, packetEcho.LocalAddr().(*net.UDPAddr))
	}}
	gateway := relay.NewGateway(ctx, map[identity.Pin]relay.Policy{pins[0]: policy})
	defer gateway.Close()
	srv, pc := openPair(t, "4", "127.0.0.1:0")
	defer srv.Close()
	defer pc.Close()
	serverCtx, stopServer := context.WithCancel(ctx)
	fault := &interruptDownload{Gateway: gateway, h2Only: os.Getenv("CONTINUITY_PACKET_H2") == "1", repeat: !single && os.Getenv("CONTINUITY_PACKET_REPEAT") == "1"}
	serving := make(chan error, 1)
	go func() { serving <- (link.Bindings{{TCP: srv, UDP: pc}}).Serve(serverCtx, cfg, fault, nil) }()
	defer func() {
		stopServer()
		if err := <-serving; err != nil {
			t.Error(err)
		}
	}()
	remote, alt := srv.Addr().String(), ""
	if failover {
		// Both families have a route. The primary accepts no application
		// traffic and silently discards all datagrams.
		blackhole, silent := openPair(t, "6", "[::1]:0")
		defer blackhole.Close()
		defer silent.Close()
		remote, alt = blackhole.Addr().String(), remote
	}
	repair := os.Getenv("CONTINUITY_PACKET_REPAIR") == "1"
	selective := os.Getenv("CONTINUITY_PACKET_RETRY") == "1"
	ordered := os.Getenv("CONTINUITY_PACKET_STREAM") == "1"
	if single {
		ordered, selective, repair = true, false, false
	}
	raw, _ := json.Marshal(relay.NativeConfig{Session: single, UDPRetry: selective, UDPRepair: repair, UDPStream: ordered, Extended: extended, ClientConfig: relay.ClientConfig{Interface: "lo0", Identity: client, ServerCertificate: server + ".pem", Remote: remote, AlternateRemote: alt, UDP: true, QueueStart: !single, Stats: true}})
	file := filepath.Join(tmp, "core.json")
	if err = os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		unix.CloseOnExec(fd)
		if err := unix.SetNonblock(fd, true); err != nil {
			t.Fatal(err)
		}
	}
	wire := &device{file: os.NewFile(uintptr(fds[0]), "parent")}
	defer wire.Close()
	child := os.NewFile(uintptr(fds[1]), "child")
	defer child.Close()
	// Darwin's default 4 KiB Unix datagram queue holds just two MTU packets.
	// Give the simulated app room to send one 128 KiB TCP window plus framing
	// while the child is descheduled. Keep the core's output path unchanged.
	if err := unix.SetsockoptInt(fds[1], unix.SOL_SOCKET, unix.SO_RCVBUF, 256<<10); err != nil {
		t.Fatal("child receive buffer:", err)
	}
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCoreChild$")
	if path := os.Getenv("CONTINUITY_CORE_BINARY"); path != "" {
		cmd = exec.CommandContext(ctx, path, file)
	}
	cmd.Env = append(os.Environ(), "CONTINUITY_CHILD_CONFIG="+file)
	cmd.ExtraFiles = []*os.File{child}
	var logs bytes.Buffer
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	child.Close()
	defer func() {
		cmd.Process.Signal(syscall.SIGTERM)
		if err := cmd.Wait(); err != nil {
			t.Errorf("core shutdown: %v %s", err, logs.String())
		}
		if fault.repeat {
			matched := false
			for line := range bytes.Lines(logs.Bytes()) {
				var result routeResult
				if json.Unmarshal(line, &result) == nil && result.OK != nil && *result.OK && result.FrameHedges == 1 && result.HedgeWins == 1 && result.FrameTimeouts == 1 && result.Retries == 2 && result.H2Opened && result.H3Opened {
					matched = true
				}
			}
			if !matched {
				t.Error("missing completed stream with one cut, one overlap and one timed retry")
			}
		}
		if single {
			if !bytes.Contains(logs.Bytes(), []byte(`"session":true`)) {
				t.Error("missing transport report")
			}
		} else if !bytes.Contains(logs.Bytes(), []byte(`"prefixStart":true`)) {
			t.Errorf("combined open not used: %s", logs.String())
		}
	}()
	apps := appStack(t, ctx, wire)
	type testCase struct {
		host     string
		tcp, udp uint16
	}
	cases := []testCase{{"1.1.1.1", 443, 443}, {"2606:4700:4700::1111", 443, 443}}
	if extended {
		cases = append(cases, testCase{"1.1.1.1", 22, 3478}, testCase{"2606:4700:4700::1111", 8443, 3481})
	}
	for run, tc := range cases {
		i := run % 2
		proto := ipv4.ProtocolNumber
		if i == 1 {
			proto = ipv6.ProtocolNumber
		}
		dst := tcpip.FullAddress{Addr: netip.MustParseAddr(tc.host), Port: tc.tcp, NIC: 1}
		// A warm stream waits only 40 ms for initial data. Prepare it
		// before dialing so random generation cannot consume that window.
		payload := make([]byte, 1048811)
		rand.Read(payload)
		c, err := gonet.DialContextTCP(ctx, apps, dst, proto)
		if err != nil {
			t.Fatal(err)
		}
		limit := 6 * time.Second
		if run == 0 && fault.repeat {
			limit = 12 * time.Second
		}
		c.SetDeadline(time.Now().Add(limit))
		// Send the prefix inline before scheduling the bulk writer.
		n, err := c.Write(payload[:1024])
		if err != nil || n != 1024 {
			c.Close()
			t.Fatalf("TCP prefix wrote %d bytes: %v", n, err)
		}
		wrote := make(chan error, 1)
		go func() {
			_, err := io.Copy(c, bytes.NewReader(payload[n:]))
			if err == nil {
				err = c.CloseWrite()
			}
			wrote <- err
		}()
		got, err := io.ReadAll(io.LimitReader(c, int64(len(payload)+1)))
		c.Close()
		if e := <-wrote; e != nil || err != nil || !bytes.Equal(got, payload) {
			s := apps.Stats().TCP
			t.Logf("app rx %d tx %d errors %d", s.ValidSegmentsReceived.Value(), s.SegmentsSent.Value(), s.SegmentSendErrors.Value())
			t.Fatalf("TCP family %d %d bytes, %v %v", i, len(got), err, e)
		}
		if run == 0 && fault.repeat && fault.hangs.Load() != 2 {
			t.Fatal("missing repeated stalls", fault.hangs.Load())
		}
		if !single && !fault.cut.Load() || dials.Load() != int64(run+1) {
			t.Fatal("interruption skipped or target reconnected")
		}
		t.Logf("TCP %s port %d verified %d bytes", protoName(i), tc.tcp, len(got))
		dst.Port = tc.udp
		var conns []*gonet.UDPConn
		for range 2 {
			conn, err := gonet.DialUDP(apps, nil, &dst, proto)
			if err != nil {
				t.Fatal(err)
			}
			conns = append(conns, conn)
			conn.SetDeadline(time.Now().Add(6 * time.Second))
		}
		start := time.Now()
		for _, length := range []int{8, 1200, 1350} {
			for j, conn := range conns {
				if _, err := conn.Write(bytes.Repeat([]byte{byte(j + 1)}, length)); err != nil {
					t.Fatal(err)
				}
			}
			for j, conn := range conns {
				var b [1500]byte
				n, err := conn.Read(b[:])
				if err != nil || !bytes.Equal(b[:n], bytes.Repeat([]byte{byte(j + 1)}, length)) {
					t.Fatalf("datagram family %d stream %d received %d: %v", i, j, n, err)
				}
			}
			if failover && length == 8 {
				elapsed := time.Since(start)
				t.Logf("silent primary, pair %d, both first UDP echoes in %s", run+1, elapsed)
				if elapsed > time.Second {
					t.Fatal("UDP failover exceeded one second")
				}
			}
		}
		for _, conn := range conns {
			conn.Close()
		}
		t.Logf("UDP %s port %d verified two simultaneous flows", protoName(i), tc.udp)
	}
	peers := 0
	fault.peers.Range(func(_, _ any) bool { peers++; return true })
	if single {
		if fault.sessions.Load() != 1 || fault.gets.Load() != 0 || fault.connects.Load() != 0 {
			t.Fatalf("expected one shared request, got sessions=%d gets=%d datagrams=%d", fault.sessions.Load(), fault.gets.Load(), fault.connects.Load())
		}
		return
	}
	t.Logf("UDP connections %d, independent flows %d", peers, fault.connects.Load())
	var wantRepairs int64
	if repair {
		wantRepairs = int64(len(cases) * 2)
	}
	if fault.repairs.Load() != wantRepairs {
		t.Fatalf("repair requested on %d flows, want %d", fault.repairs.Load(), wantRepairs)
	}
	var wantRetries int64
	if selective {
		wantRetries = int64(len(cases) * 2)
	}
	if n := fault.retries.Load(); n != wantRetries {
		t.Fatalf("selective delivery requested on %d flows, want %d", n, wantRetries)
	}
	var wantStreams int64
	if ordered {
		wantStreams = int64(len(cases) * 2)
	}
	if n := fault.streams.Load(); n != wantStreams {
		t.Fatalf("ordered delivery requested on %d flows, want %d", n, wantStreams)
	}
	if ordered && fault.h2Only && fault.h2Count.Load() != wantStreams {
		t.Fatalf("ordered HTTP/2 used on %d flows, want %d", fault.h2Count.Load(), wantStreams)
	}
	if peers != 1 || fault.connects.Load() != int64(len(cases)*2) {
		t.Fatal("unexpected UDP session count")
	}
}

func appStack(t *testing.T, ctx context.Context, wire *device) *stack.Stack {
	t.Helper()
	ctx, cancel := context.WithCancel(ctx)
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	nic := channel.New(256, packet.MTU, "")
	if err := s.CreateNIC(1, nic); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"192.0.2.5", "fd00::5"} {
		addr := netip.MustParseAddr(ip)
		p := ipv4.ProtocolNumber
		if addr.Is6() {
			p = ipv6.ProtocolNumber
		}
		if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: p, AddressWithPrefix: netip.PrefixFrom(addr, addr.BitLen())}, stack.AddressProperties{}); err != nil {
			t.Fatal(err)
		}
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			pkt := nic.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			pkt.DecRef()
			_, err := wire.Write(v.AsSlice())
			v.Release()
			if err != nil {
				if ctx.Err() == nil && !errors.Is(err, os.ErrClosed) {
					t.Errorf("app write: %v", err)
				}
				return
			}
		}
	})
	wg.Go(func() {
		var b [packet.MTU]byte
		for {
			n, err := wire.Read(b[:])
			if err != nil {
				return
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(bytes.Clone(b[:n]))})
			proto := ipv4.ProtocolNumber
			if b[0]>>4 == 6 {
				proto = ipv6.ProtocolNumber
			}
			nic.InjectInbound(proto, pkt)
			pkt.DecRef()
		}
	})
	t.Cleanup(func() { cancel(); wire.Close(); wg.Wait(); s.Destroy(); nic.Close() })
	return s
}

func protoName(i int) string { return []string{"IPv4", "IPv6"}[i] }

type interruptDownload struct {
	*relay.Gateway
	peers    sync.Map
	sessions atomic.Int64
	connects atomic.Int64
	repairs  atomic.Int64
	retries  atomic.Int64
	streams  atomic.Int64
	h2Only   bool
	h2Count  atomic.Int64
	repeat   bool
	gets     atomic.Int32
	hangs    atomic.Int32
	cut      atomic.Bool
}

func (g *interruptDownload) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && r.URL.Path == "/session" {
		g.sessions.Add(1)
	}
	if g.h2Only && r.Method == http.MethodHead && r.URL.Path == "/packet" && r.ProtoMajor == 3 {
		// UDP handshake succeeds, but this carrier has no packet grant.
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.Method == http.MethodConnect || r.Method == http.MethodPost && r.URL.Path == "/udp" {
		if r.ProtoMajor == 2 {
			g.h2Count.Add(1)
		}
		g.peers.Store(r.RemoteAddr, true)
		if r.Header.Get("Continuity-UDP-Repair") == "xor6-1" {
			g.repairs.Add(1)
		} else if r.Header.Get("Continuity-UDP-Repair") == "retry-1" {
			g.retries.Add(1)
		}
		if v := r.Header.Get("Continuity-UDP-Delivery"); v == "stream-1" || v == "stream-h2-1" {
			g.streams.Add(1)
		}
		g.connects.Add(1)
	}
	if r.Method == http.MethodGet {
		n := g.gets.Add(1)
		if n == 1 {
			w = &partialFrame{ResponseWriter: w, cut: &g.cut}
		} else if g.repeat && n <= 3 {
			w = &partialFrame{ResponseWriter: w, hangs: &g.hangs, ctx: r.Context()}
		}
	}
	g.Gateway.ServeHTTP(w, r)
}

type partialFrame struct {
	http.ResponseWriter
	cut   *atomic.Bool
	hangs *atomic.Int32
	ctx   context.Context
	sent  int
}

func (w *partialFrame) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *partialFrame) Write(b []byte) (int, error) {
	if w.sent >= 128<<10 && len(b) > 4 {
		if w.hangs != nil {
			// Let a prefix through first so each retry obtains a new cursor.
			n, err := w.ResponseWriter.Write(b[:3])
			if err != nil {
				return n, err
			}
			if err = http.NewResponseController(w.ResponseWriter).Flush(); err != nil {
				return n, err
			}
			w.hangs.Add(1)
			<-w.ctx.Done()
			return n, w.ctx.Err()
		}
		w.cut.Store(true)
		n, _ := w.ResponseWriter.Write(b[:len(b)/2])
		return n, io.ErrUnexpectedEOF
	}
	n, err := w.ResponseWriter.Write(b)
	w.sent += n
	return n, err
}

// TCP and UDP use independent ephemeral port ranges. Only retry when
// setup collides, before the core is started or traffic is exchanged.
func openPair(t *testing.T, family, address string) (net.Listener, net.PacketConn) {
	t.Helper()
	for range 10 {
		ln, err := net.Listen("tcp"+family, address)
		if err != nil {
			t.Fatal(err)
		}
		pc, err := net.ListenPacket("udp"+family, ln.Addr().String())
		if err == nil {
			return ln, pc
		}
		ln.Close()
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal(err)
		}
	}
	t.Fatal("no free loopback TCP/UDP pair")
	return nil, nil
}
