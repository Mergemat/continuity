package relay

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// BenchmarkFlowMixed separates the first transfer from subsequent transfers
// on one authenticated socket. Use -benchtime=1x -count=5 under a controlled
// network delay. All destinations are in memory, including the bulk origin.
func BenchmarkFlowMixed(b *testing.B) { benchmarkMixed(b, false, false) }

func BenchmarkFlowMixedUpload(b *testing.B) { benchmarkMixed(b, true, false) }

// BenchmarkFlowPacedUpload reproduces a slow receiver on loopback
// without network privileges. Use -benchtime=1x. Both the upload and
// the eight foreground exchanges share a single authenticated socket.
func BenchmarkFlowPacedUpload(b *testing.B) {
	benchmarkMixed(b, true, true)
}

type pacedListener struct{ net.Listener }

func (l pacedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if err := c.(*net.TCPConn).SetReadBuffer(32 << 10); err != nil {
		c.Close()
		return nil, err
	}
	return &pacedConn{Conn: c}, nil
}

type pacedConn struct {
	net.Conn
	next time.Time
}

func (c *pacedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p[:min(len(p), 4<<10)])
	// Drain at 1 MiB/s without accumulating credit while idle.
	now := time.Now()
	if now.Sub(c.next) > 2*time.Millisecond {
		c.next = now
	}
	c.next = c.next.Add(time.Duration(n) * time.Second / (1 << 20))
	time.Sleep(time.Until(c.next))
	return n, err
}

type shortSchedule struct {
	count           int
	delay, interval time.Duration
}

func benchmarkMixed(b *testing.B, upload, paced bool) {
	bulk := netip.MustParseAddrPort("1.0.0.1:443")
	schedule := shortSchedule{count: 4, interval: 175 * time.Millisecond}
	size := 1 << 20
	if paced {
		size = 4 << 20
		schedule = shortSchedule{count: 8, delay: 425 * time.Millisecond, interval: 425 * time.Millisecond}
	}
	data := bytes.Repeat([]byte("flow"), size/4)
	dial := func(ctx context.Context, dst netip.AddrPort, udp bool) (io.ReadWriteCloser, error) {
		if dst != bulk {
			return echoDial(ctx, dst, udp)
		}
		a, peer := net.Pipe()
		go func() {
			defer peer.Close()
			if upload {
				got := make([]byte, len(data))
				if _, err := io.ReadFull(peer, got[:1]); err != nil {
					return
				}
				if _, err := peer.Write([]byte{1}); err != nil {
					return
				}
				if _, err := io.ReadFull(peer, got[1:]); err == nil && bytes.Equal(got, data) {
					peer.Write([]byte{2})
				}
				return
			}
			var request [1]byte
			if _, err := io.ReadFull(peer, request[:]); err == nil {
				peer.Write(data)
			}
		}()
		return pipe{a}, nil
	}
	lc := net.ListenConfig{Control: configureSocket}
	ln, err := lc.Listen(b.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { ln.Close() })
	var listener net.Listener = gatewayListener{ln}
	if paced {
		listener = pacedListener{listener}
	}
	f := fixtureOn(b, listener, 32, dial)
	f.check(b)
	first := mixedTransfer(b, f.client, bulk, data, upload, schedule)
	var reused mixedTimes
	for b.Loop() {
		x := mixedTransfer(b, f.client, bulk, data, upload, schedule)
		reused.body += x.body
		reused.short += x.short
	}
	if f.handshakes.Load() != 1 || int(f.dials.Load()) != (b.N+1)*(schedule.count+1) {
		b.Fatal("unexpected session replacement or destination count")
	}
	b.ReportMetric(0, "ns/op")
	b.ReportMetric(float64(first.body)/float64(time.Millisecond), "first-body-ms")
	b.ReportMetric(float64(first.short)/float64(time.Millisecond), "first-short-ms")
	b.ReportMetric(float64(reused.body)/float64(time.Millisecond)/float64(b.N), "reuse-body-ms")
	b.ReportMetric(float64(reused.short)/float64(time.Millisecond)/float64(b.N), "reuse-short-ms")
}

type mixedTimes struct{ body, short time.Duration }

func mixedTransfer(b *testing.B, client *Native, bulk netip.AddrPort, data []byte, upload bool, schedule shortSchedule) mixedTimes {
	b.Helper()
	ctx, cancel := context.WithCancel(b.Context())
	defer cancel()
	c, peer := net.Pipe()
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	go client.TCP(ctx, pipe{peer}, bulk)
	request, expected := []byte{1}, data
	if upload {
		// The origin acknowledges the first byte and the entire verified
		// upload. Use its second reply to measure delivery beyond local buffers.
		request, expected = data, []byte{1, 2}
	}
	written := make(chan error, 1)
	go func() { _, err := c.Write(request); written <- err }()
	got := make([]byte, len(expected))
	if _, err := io.ReadFull(c, got[:1]); err != nil {
		b.Fatal(err)
	}
	// Stagger small exchanges from the first byte. Each opens a new stream
	// and needs two round trips, even if the bulk transfer finishes early.
	start := time.Now()
	type result struct {
		elapsed time.Duration
		err     error
	}
	results := make(chan result, schedule.count)
	for j := range schedule.count {
		go func() {
			time.Sleep(time.Until(start.Add(schedule.delay + time.Duration(j)*schedule.interval)))
			begin := time.Now()
			conn := startFlow(ctx, client, false)
			defer conn.Close()
			for _, n := range []int{1500, 128} {
				if err := roundTrip(conn, n); err != nil {
					results <- result{err: err}
					return
				}
			}
			results <- result{elapsed: time.Since(begin)}
		}()
	}
	if _, err := io.ReadFull(c, got[1:]); err != nil {
		b.Fatal(err)
	}
	elapsed := time.Since(start)
	if err := <-written; err != nil {
		b.Fatal(err)
	}
	if !bytes.Equal(got, expected) {
		b.Fatal("bulk transfer corrupted")
	}
	var sum time.Duration
	for range schedule.count {
		r := <-results
		if r.err != nil {
			b.Fatal("short request failed", r.err)
		}
		sum += r.elapsed
	}
	return mixedTimes{elapsed, sum / time.Duration(schedule.count)}
}
