package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"

	"continuity.local/continuity/internal/labtrace"
	"continuity.local/continuity/internal/relay"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// TestLabRoute only runs when explicitly pointed at a private packet-lab
// fixture. The real packet core owns an isolated datagram socket pair.
func TestLabRoute(t *testing.T) {
	file := os.Getenv("CONTINUITY_PACKET_LAB")
	if file == "" {
		t.Skip("requires a dedicated packet-lab fixture")
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var cfg relay.NativeConfig
	if json.Unmarshal(raw, &cfg) != nil || !cfg.Extended || !cfg.UDP || cfg.Interface == "" {
		t.Fatal("invalid packet lab profile")
	}
	recovery := os.Getenv("CONTINUITY_LAB_RECOVERY")
	timeout := 80 * time.Second
	switch recovery {
	case "repeat-wan":
		timeout = 165 * time.Second
	case "soak":
		timeout = 340 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		unix.CloseOnExec(fd)
		if err = unix.SetNonblock(fd, true); err != nil {
			t.Fatal(err)
		}
	}
	wire := &device{file: os.NewFile(uintptr(fds[0]), "fixture")}
	defer wire.Close()
	child := os.NewFile(uintptr(fds[1]), "lab-core")
	defer child.Close()
	binaryPath := os.Getenv("CONTINUITY_CORE_BINARY")
	if binaryPath == "" {
		t.Fatal("missing core executable")
	}
	cmd := exec.CommandContext(ctx, binaryPath, "--managed")
	cmd.ExtraFiles = []*os.File{child}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	// Wait for the final TCP summary before stopping the managed child.
	// The application sees EOF before the protocol finishes cleanup.
	cfg.Stats = true
	if recovery == "udp-repair" {
		cfg.UDPRepair = true
	}
	logs := &routeLogs{finished: make(chan routeResult, 3)}
	cmd.Stderr = logs
	start := time.Now()
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	child.Close()
	defer func() {
		in.Close()
		if err := cmd.Wait(); err != nil {
			t.Error("core exit", err)
		}
		s := bufio.NewScanner(&logs.Buffer)
		for s.Scan() {
			if json.Valid(s.Bytes()) {
				t.Logf("core %s", s.Text())
			}
		}
	}()
	if err = json.NewEncoder(in).Encode(cfg); err != nil {
		t.Fatal(err)
	}
	if ready, _ := bufio.NewReader(out).ReadString('\n'); ready != "continuity-ready-v1\n" {
		t.Fatal("no authenticated packet grant")
	}
	t.Logf("ready_ms=%d", time.Since(start).Milliseconds())
	apps := appStack(t, ctx, wire)
	want := 1
	switch recovery {
	case "udp", "udp-check", "udp-repair":
		t.Run("receipt", func(t *testing.T) { routeUDP(t, ctx, apps, recovery) })
	case "soak":
		t.Run("soak", func(t *testing.T) { routeSoak(t, ctx, apps) })
	case "repeat", "repeat-wan":
		limit := 70 * time.Second
		if recovery == "repeat-wan" {
			limit = 150 * time.Second
		}
		t.Run("repeat", func(t *testing.T) { routeTCPWithDeadline(t, ctx, apps, 0, (3<<20)+(128<<10), limit) })
	case "baseline", "check", "hedge":
		t.Run("recovery", func(t *testing.T) {
			elapsed := routeTCP(t, ctx, apps, 0, 512<<10)
			if recovery == "baseline" && elapsed < 9*time.Second {
				t.Fatal("baseline finished before the fixture delay, check -partial-frame")
			}
		})
	case "":
		t.Run("datagrams", func(t *testing.T) { routeUDP(t, ctx, apps, "") })
		t.Run("probe", func(t *testing.T) { routeTCP(t, ctx, apps, 0, 8192) })
		if os.Getenv("CONTINUITY_LAB_TRANSFER") == "1" {
			t.Run("down", func(t *testing.T) { routeTCP(t, ctx, apps, 0, 2<<20) })
			t.Run("up", func(t *testing.T) { routeTCP(t, ctx, apps, 512<<10, 0) })
			want += 2
		}
	default:
		t.Fatal("unknown recovery mode")
	}
	if t.Failed() {
		return
	}
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for range want {
		select {
		case result := <-logs.finished:
			if !*result.OK {
				t.Error("verified payload but TCP session did not close cleanly")
			}
			if (recovery == "repeat" || recovery == "repeat-wan") && (result.FrameHedges != 12 || result.HedgeWins != 12 || result.FrameTimeouts != 0 || result.Retries != 0 || !result.H2Opened || !result.H3Opened) {
				t.Error("expected twelve winning reserve reads without a serial retry")
			}
			serial := result.FrameTimeouts == 1 && result.Retries >= 1 && result.HedgeWins == 0
			early := result.FrameHedges == 1 && result.HedgeWins == 1 && result.FrameTimeouts == 0 && result.Retries == 0
			if recovery == "hedge" && !early {
				t.Error("reserve did not win before timeout")
			}
			if (recovery == "check" || recovery == "hedge") && (!(serial || early) || !result.H2Opened || !result.H3Opened) {
				t.Error("missing recovery over authenticated reserve")
			}
			if recovery == "baseline" && (result.Retries != 0 || result.FrameTimeouts != 0 || result.FrameHedges != 0) {
				t.Error("baseline retried")
			}
		case <-deadline.C:
			t.Fatal("missing final TCP session summary")
		}
	}
}

type routeResult struct {
	OK                     *bool
	FrameTimeouts, Retries uint64
	FrameHedges, HedgeWins uint64
	H2Opened, H3Opened     bool
}

// os/exec serializes writes and joins the writer before Wait returns.
type routeLogs struct {
	Buffer   bytes.Buffer
	pending  []byte
	finished chan routeResult
}

func (l *routeLogs) Write(b []byte) (int, error) {
	l.Buffer.Write(b)
	l.pending = append(l.pending, b...)
	for {
		i := bytes.IndexByte(l.pending, '\n')
		if i < 0 {
			break
		}
		var v routeResult
		if json.Unmarshal(l.pending[:i], &v) == nil && v.OK != nil {
			select {
			case l.finished <- v:
			default:
			}
		}
		l.pending = l.pending[i+1:]
	}
	return len(b), nil
}

// Observe the pause the application actually sees, including the handshake
// of a replacement stream. Skip the initial challenge and final digest.
type routeReader struct {
	io.Reader
	longest       time.Duration
	offset, total int
	pauses        []time.Duration
}

func (r *routeReader) Read(b []byte) (int, error) {
	start := time.Now()
	n, err := r.Reader.Read(b)
	d := time.Since(start)
	if d >= time.Second && len(r.pauses) < 32 {
		r.pauses = append(r.pauses, d.Truncate(time.Millisecond))
	}
	if d > r.longest {
		r.longest, r.offset = d, r.total
	}
	r.total += n
	return n, err
}

func routeTCP(t *testing.T, ctx context.Context, apps *stack.Stack, up, down int) time.Duration {
	t.Helper()
	return routeTCPWithDeadline(t, ctx, apps, up, down, 20*time.Second)
}
func routeTCPWithDeadline(t *testing.T, ctx context.Context, apps *stack.Stack, up, down int, limit time.Duration) time.Duration {
	t.Helper()
	payload := make([]byte, 40+up)
	rand.Read(payload)
	binary.BigEndian.PutUint32(payload[32:], uint32(up))
	binary.BigEndian.PutUint32(payload[36:], uint32(down))
	sum := sha256.Sum256(payload[40:])
	start := time.Now()
	dst := tcpip.FullAddress{Addr: netip.MustParseAddr("1.1.1.1"), Port: 8443, NIC: 1}
	conn, err := gonet.DialContextTCP(ctx, apps, dst, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(start.Add(limit))
	if _, err = io.Copy(conn, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	if err = conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var ack [64]byte
	if _, err = io.ReadFull(conn, ack[:]); err != nil {
		t.Fatal("challenge", err)
	}
	if !bytes.Equal(payload[:32], ack[:32]) || !bytes.Equal(ack[32:], sum[:]) {
		t.Fatal("wrong challenge or upload digest")
	}
	first := time.Since(start)
	h := sha256.New()
	body := &routeReader{Reader: conn}
	n, err := io.CopyN(h, body, int64(down))
	if down > 0 {
		t.Logf("longest_read_ms=%d after_bytes=%d pauses=%v", body.longest.Milliseconds(), body.offset, body.pauses)
	}
	if err != nil {
		t.Fatal("download", n, err)
	}
	if _, err = io.ReadFull(conn, ack[:32]); err != nil || !bytes.Equal(h.Sum(nil), ack[:32]) {
		t.Fatal("download digest", err)
	}
	elapsed := time.Since(start)
	if n, err := conn.Read(ack[:1]); err != io.EOF || n != 0 {
		t.Fatal("missing EOF", err)
	}
	t.Logf("verified up=%d down=%d ack_ms=%d total_ms=%d goodput_mbps=%.3f", up, down, first.Milliseconds(), elapsed.Milliseconds(), float64(up+down)*8/elapsed.Seconds()/1e6)
	return elapsed
}

func routeUDP(t *testing.T, ctx context.Context, apps *stack.Stack, mode string) {
	t.Helper()
	dst := tcpip.FullAddress{Addr: netip.MustParseAddr("1.1.1.1"), Port: 3478, NIC: 1}
	c, err := gonet.DialUDP(apps, nil, &dst, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const count = labtrace.Count
	var challenge [32]byte
	rand.Read(challenge[:])
	inject := mode == "udp-check"
	interval := 75 * time.Millisecond
	if mode != "" && os.Getenv("CONTINUITY_LAB_BURST") == "1" {
		interval = 25 * time.Millisecond
	}
	var payload [count][]byte
	for i := range count {
		payload[i] = make([]byte, []int{32, 1200, 1350}[i%3])
		rand.Read(payload[i])
		payload[i][0] = byte(i)
		if mode != "" {
			labtrace.Tag(payload[i], labtrace.ID(challenge[:24]), i)
		}
	}
	start := time.Now()
	c.SetDeadline(start.Add(count*interval + 3125*time.Millisecond))
	var sent [count]time.Time
	var received [count]time.Time
	done := make(chan bool, 1)
	go func() {
		var buf [1600]byte
		for n := 0; n < count; {
			size, e := c.Read(buf[:])
			if e != nil {
				break
			}
			i := int(buf[0])
			if size == 0 || i >= count || !bytes.Equal(payload[i], buf[:size]) {
				done <- false
				return
			}
			if inject && i == 25 {
				continue
			} // Hide one valid echo from the client.
			if received[i].IsZero() {
				received[i] = time.Now()
				n++
			}
		}
		done <- true
	}()
	for i, b := range payload {
		sent[i] = time.Now()
		if inject && i == 7 {
			time.Sleep(interval)
			continue
		}
		if _, err = c.Write(b); err != nil {
			t.Fatal(err)
		}
		time.Sleep(interval)
	}
	if !<-done {
		t.Fatal("wrong echo")
	}
	var times []int64
	var sizes [3]int
	var missing []int
	var gap, longest int
	first := int64(-1)
	cold := int64(-1)
	for i, r := range received {
		if r.IsZero() {
			missing = append(missing, i)
			gap++
			longest = max(longest, gap)
			continue
		}
		gap = 0
		delay := r.Sub(sent[i]).Milliseconds()
		if cold < 0 || r.Sub(start).Milliseconds() < cold {
			cold = r.Sub(start).Milliseconds()
		}
		if first < 0 {
			first = delay
		}
		times = append(times, delay)
		sizes[i%3]++
	}
	if mode != "" {
		receivedBits := labtrace.All
		for _, i := range missing {
			receivedBits &^= 1 << i
		}
		checkReceipt(t, ctx, apps, challenge, receivedBits, inject)
	}
	if len(times) == 0 {
		t.Fatal("no UDP replies")
	}
	slices.Sort(times)
	t.Logf("interval_ms=%d missing_indices=%v longest_gap_packets=%d", interval.Milliseconds(), missing, longest)
	t.Logf("echo=%d/%d by_size=%v first_echo_ms=%d first_rtt_ms=%d median_ms=%d p95_ms=%d", len(times), count, sizes, cold, first, times[len(times)/2], times[(95*len(times)-1)/100])
}

// One application connection across multiple cursor renewals. Keep the
// entire response below the minimum byte threshold of the fault fixture.
func routeSoak(t *testing.T, ctx context.Context, apps *stack.Stack) {
	t.Helper()
	start := time.Now()
	dst := tcpip.FullAddress{Addr: netip.MustParseAddr("1.1.1.1"), Port: 8443, NIC: 1}
	c, err := gonet.DialContextTCP(ctx, apps, dst, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var header [40]byte
	rand.Read(header[:32])
	binary.BigEndian.PutUint64(header[32:], ^uint64(0))
	c.SetDeadline(time.Now().Add(15 * time.Second))
	if n, err := c.Write(header[:]); err != nil || n != len(header) {
		t.Fatal("echo open", n, err)
	}
	var sent, got [2048]byte
	var times []int64
	for i := range 96 {
		if i == 48 {
			t.Logf("idle_start_ms=%d", time.Since(start).Milliseconds())
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(100 * time.Second):
			}
		}
		rand.Read(sent[:])
		binary.BigEndian.PutUint32(sent[:], uint32(i))
		before := time.Now()
		c.SetDeadline(before.Add(15 * time.Second))
		if n, err := c.Write(sent[:]); err != nil || n != len(sent) {
			t.Fatal("write", i, n, err)
		}
		if i == 95 {
			if err := c.CloseWrite(); err != nil {
				t.Fatal(err)
			}
		}
		if n, err := io.ReadFull(c, got[:]); err != nil || got != sent {
			t.Fatal("echo mismatch", i, n, err)
		}
		elapsed := time.Since(before)
		times = append(times, elapsed.Milliseconds())
		if i == 48 || (i+1)%12 == 0 {
			t.Logf("verified_records=%d elapsed_ms=%d last_ms=%d", i+1, time.Since(start).Milliseconds(), elapsed.Milliseconds())
		}
		if i != 95 && i != 47 && elapsed < time.Second {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(time.Second - elapsed):
			}
		}
	}
	if n, err := c.Read(got[:1]); n != 0 || err != io.EOF {
		t.Fatal("unexpected final bytes", n, err)
	}
	t.Logf("record_ms=%v", times)
	afterIdle := times[48]
	slices.Sort(times)
	t.Logf("total_ms=%d after_idle_ms=%d median_ms=%.1f p95_ms=%d max_ms=%d", time.Since(start).Milliseconds(), afterIdle, float64(times[47]+times[48])/2, times[91], times[95])
}

// Query the same private echo service over a reliable application
// connection after the UDP window closes. No wall clock sync is needed.
func checkReceipt(t *testing.T, ctx context.Context, apps *stack.Stack, challenge [32]byte, received uint64, inject bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	dst := tcpip.FullAddress{Addr: netip.MustParseAddr("1.1.1.1"), Port: 8443, NIC: 1}
	conn, err := gonet.DialContextTCP(ctx, apps, dst, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	query := binary.BigEndian.AppendUint64(challenge[:], labtrace.Query)
	if _, err = io.Copy(conn, bytes.NewReader(query)); err != nil {
		t.Fatal(err)
	}
	if err = conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var reply labtrace.Reply
	if _, err = io.ReadFull(conn, reply[:]); err != nil {
		t.Fatal("missing UDP receipt", err)
	}
	var extra [1]byte
	if n, err := conn.Read(extra[:]); n != 0 || err != io.EOF {
		t.Fatal("invalid receipt termination", n, err)
	}
	r, err := reply.Decode(challenge, received)
	if err != nil {
		t.Fatal(err)
	}
	before, local, after := labtrace.All&^r.Seen, r.Seen&^r.Echoed, r.Echoed&^received
	indices := func(bits uint64) []int {
		var out []int
		for i := range labtrace.Count {
			if bits&(1<<i) != 0 {
				out = append(out, i)
			}
		}
		return out
	}
	t.Logf("before_echo=%v echo_write_failed=%v after_echo=%v duplicate_requests=%v", indices(before), indices(local), indices(after), indices(r.Duplicates))
	if inject && (before != 1<<7 || local != 0 || after != 1<<25 || r.Duplicates != 0) {
		t.Fatal("UDP loss attribution did not match injected omissions")
	}
}
