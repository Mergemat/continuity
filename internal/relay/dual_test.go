package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
)

// Discard downstream traffic while allowing server writes to succeed.
// The client sees no TCP reset and must detect lack of progress.
type mutedConn struct {
	net.Conn
	mute atomic.Bool
}

func (c *mutedConn) Write(data []byte) (int, error) {
	if c.mute.Load() {
		return len(data), nil
	}
	return c.Conn.Write(data)
}

// Hold an accepted TLS socket until the other family has carried bytes.
// The test then closes the established TCP socket on the server side.
type gatedListener struct {
	net.Listener
	gate     <-chan struct{}
	accepted chan net.Conn
	ctx      context.Context
}

func (l *gatedListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	select {
	case <-l.gate:
	case <-l.ctx.Done():
		conn.Close()
		return nil, net.ErrClosed
	}
	conn = &mutedConn{Conn: conn}
	select {
	case l.accepted <- conn:
	default:
	}
	return conn, nil
}

func TestDualAddress(t *testing.T) {
	for _, scenario := range []string{"ipv4", "ipv6", "silent", "all paths", "missing IPv6 SAN"} {
		t.Run(scenario, func(t *testing.T) {
			limit, requestTimeout := 10*time.Second, 4*time.Second
			if scenario == "silent" {
				limit, requestTimeout = 20*time.Second, 12*time.Second
			}
			ctx, cancel := context.WithTimeout(t.Context(), limit)
			defer cancel()
			dir := t.TempDir()
			server, device := filepath.Join(dir, "server"), filepath.Join(dir, "device")
			names := "127.0.0.1,::1"
			if scenario == "missing IPv6 SAN" {
				names = "127.0.0.1"
			}
			if err := identity.Generate(server, names); err != nil {
				t.Fatal(err)
			}
			if err := identity.Generate(device, "127.0.0.1"); err != nil {
				t.Fatal(err)
			}
			cfg, _, err := identity.Load(device, []string{server + ".pem"}, false)
			if err != nil {
				t.Fatal(err)
			}
			all := scenario == "all paths" || scenario == "missing IPv6 SAN"
			var b link.Bindings
			defer func() { b.Close() }()
			var addresses [2]string
			gate := make(chan struct{})
			ready := make(chan struct{})
			close(ready)
			first := make(chan net.Conn, 1)
			for i, addr := range []string{"127.0.0.1:0", "[::1]:0"} {
				tcp, pc := pairedListenerAt(t, addr)
				var l net.Listener = tcp
				addresses[i] = l.Addr().String()
				if !all {
					// Both advertised UDP ports remain silent, even with no
					// connection refused notifications from the operating system.
					defer pc.Close()
					pc, err = net.ListenPacket("udp", addr)
					if err != nil {
						t.Fatal(err)
					}
					if (i == 0) == (scenario == "ipv4") {
						l = &gatedListener{l, ready, first, ctx}
					} else {
						l = &gatedListener{l, gate, nil, ctx}
					}
				}
				b = append(b, link.Binding{TCP: l, UDP: pc})
			}
			upstream := listener(t)
			sc := ServerConfig{Identity: server, Devices: []Device{{Certificate: device + ".pem", Limit: 1, Upstream: upstream.Addr().String()}}}
			serverDone := make(chan error, 1)
			go func() { serverDone <- serve(ctx, sc, b) }()
			pool, err := link.NewPool(ctx, cfg, new(net.Dialer), addresses[0], addresses[0], addresses[1])
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			c := pool.Client(requestTimeout)
			if scenario == "silent" {
				// The gateway sends idle heartbeats every two seconds.
				// A shorter stall interval would retire the healthy reserve
				// during a slow upload. Exercise the managed client deadlines.
				c.Stall = 4 * time.Second
				c.TraceDownload = true
			}
			local := listener(t)
			app, err := net.DialTCP("tcp", nil, local.Addr().(*net.TCPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer app.Close()
			front, err := local.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer front.Close()
			clientDone := make(chan error, 1)
			go func() { clientDone <- c.Run(ctx, front) }()
			deadline, _ := ctx.Deadline()
			upstream.SetDeadline(deadline)
			back, err := upstream.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer back.Close()
			back.SetDeadline(deadline)
			app.SetDeadline(deadline)
			transfer := func(src, dst *net.TCPConn, n int) {
				data := make([]byte, n)
				rand.Read(data)
				written := make(chan error, 1)
				go func() { _, err := src.Write(data); written <- err }()
				got := make([]byte, len(data))
				if _, err := io.ReadFull(dst, got); err != nil {
					t.Fatal(err)
				}
				if err := <-written; err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, data) {
					t.Fatal("data mismatch")
				}
			}
			transfer(app, back, 101)
			transfer(back, app, 32787)
			start := pool.Family(c.Active())
			if !all && scenario != "silent" && start != scenario {
				t.Fatal("wrong starting family", start)
			}
			close(gate)
			want := [4]bool{all, true, all, true}
			if scenario == "missing IPv6 SAN" {
				want = [4]bool{true, true, false, false}
			}
			for c.OpenedPaths() != want {
				select {
				case <-ctx.Done():
					t.Fatalf("opened %v, expected %v", c.OpenedPaths(), want)
				case <-time.After(time.Millisecond):
				}
			}
			switch scenario {
			case "all paths":
				c.DropAddress()
			case "missing IPv6 SAN":
				if start != "ipv4" {
					t.Fatal("unverified address won")
				}
			default:
				select {
				case conn := <-first:
					if scenario == "silent" {
						conn.(*mutedConn).mute.Store(true)
					} else {
						conn.Close()
					}
				case <-ctx.Done():
					t.Fatal("socket missing")
				}
			}
			began := time.Now()
			transfer(back, app, (2<<20)+187)
			if scenario == "silent" {
				if c.Stalls() != 1 || time.Since(began) > c.Stall+2*time.Second || pool.Family(c.Active()) == start {
					t.Fatal("failed to recover before full timeout", pool.Stats(c))
				}
				// Let the recovered stream go idle. It must deliver a fresh
				// heartbeat without another retry or a return to the muted path.
				_, _, _, before := c.DownloadTimings()
				wait := time.NewTimer(c.Stall)
				defer wait.Stop()
				for {
					_, _, _, beats := c.DownloadTimings()
					if beats > before {
						break
					}
					select {
					case <-wait.C:
						t.Fatal("no heartbeat on recovered stream", pool.Stats(c))
					case <-time.After(10 * time.Millisecond):
					}
				}
				if c.Stalls() != 1 || pool.Family(c.Active()) == start {
					t.Fatal("lost recovered stream while idle", pool.Stats(c))
				}
			}
			transfer(app, back, (1<<20)+281)
			app.CloseWrite()
			back.CloseWrite()
			for _, conn := range []*net.TCPConn{back, app} {
				var extra [1]byte
				if n, err := conn.Read(extra[:]); n != 0 || err != io.EOF {
					t.Fatal("expected clean EOF", n, err)
				}
			}
			if err := <-clientDone; err != nil {
				t.Fatal(err)
			}
			if scenario == "missing IPv6 SAN" {
				if c.OpenedPaths() != want {
					t.Fatal("invalid peer accepted")
				}
			} else if pool.Family(c.Active()) == start {
				t.Fatal("lost connection was not migrated")
			}
			t.Log(pool.Stats(c))
			cancel()
			if err := <-serverDone; err != nil {
				t.Fatal(err)
			}
		})
	}
}
