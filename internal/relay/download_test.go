package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/flowwire"
)

func warmDownload(t *testing.T, c net.Conn, path *udpPath) {
	t.Helper()
	for i := 0; i < 100 && path.down.Load() < 3; i++ {
		if err := roundTrip(c, 64); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Millisecond)
	}
	if path.down.Load() < 3 {
		t.Fatal("download path did not activate")
	}
}

func TestDownloadGapWithoutTCP(t *testing.T) {
	t.Parallel()
	f, tcp, path, _ := datagramFixture(t, false, true)
	f.check(t)
	c := startFlow(t.Context(), f.client, false)
	defer c.Close()
	warmDownload(t, c, path)
	// Move beyond the protected prefix, so only selective repair can
	// close the gap with TCP stalled.
	if err := roundTrip(c, 8192); err != nil {
		t.Fatal(err)
	}
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	tcp.pause.Store(&resume)
	path.dropDown.Store(true)
	before := path.down.Load()
	c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	if err := roundTrip(c, 16<<10); err != nil {
		t.Fatal(err)
	}
	if path.dropDown.Load() || path.down.Load()-before < 15 {
		t.Fatal("missing loss or repair")
	}
	release()
	if f.handshakes.Load() != 1 || f.dials.Load() != 1 {
		t.Fatal("destination replayed")
	}
}

func TestDownloadFallback(t *testing.T) {
	for _, mode := range []string{"initial", "active", "ack", "healthy"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			f, _, path, _ := datagramFixture(t, mode == "initial", true)
			f.check(t)
			c := startFlow(t.Context(), f.client, false)
			defer c.Close()
			if mode != "initial" {
				warmDownload(t, c, path)
			}
			if mode == "active" {
				path.blocked.Store(true)
			}
			if mode == "ack" {
				path.dropAck.Store(true)
			}
			if err := roundTrip(c, 1<<20); err != nil {
				t.Fatal(err)
			}
			if err := roundTrip(c, 123); err != nil {
				t.Fatal(err)
			}
			t.Logf("%d packets returned", path.down.Load())
			if mode == "initial" && (path.up.Load() == 0 || path.down.Load() != 0) {
				t.Fatal("expected blocked probe")
			}
			if f.handshakes.Load() != 1 || f.dials.Load() != 1 {
				t.Fatal("unexpected reconnect")
			}
		})
	}
}

func TestDownloadHalfClose(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		a, client := tcpPair(t)
		server, b := tcpPair(t)
		ln := listenTest(t)
		hub := &datagramHub{socket: udpLoopback(t, ln.Addr().String()), downloads: true}
		f := fixtureWithHub(t, ln, 4, func(context.Context, netip.AddrPort, bool) (io.ReadWriteCloser, error) { return server, nil }, nil, hub)
		f.check(t)
		go f.client.TCP(t.Context(), client, testTarget)
		if reverse {
			a, b = b, a
		}
		for _, payload := range []string{"request", "response after FIN"} {
			if _, err := io.WriteString(a, payload); err != nil {
				t.Fatal(err)
			}
			if err := a.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(b)
			if err != nil || string(got) != payload {
				t.Fatalf("reverse=%v got %q %v", reverse, got, err)
			}
			a, b = b, a
		}
	}
}

func TestDownloadOrder(t *testing.T) {
	var b bytes.Buffer
	r := &downloadReceiver{local: &b}
	frame := func(i uint64, s string) []byte { return append(binary.BigEndian.AppendUint64(nil, i), s...) }
	for _, i := range []uint64{3, 2, 3} {
		if n, err := r.accept(frame(i, string(byte('a'+i-1))), true); err != nil || n != 0 {
			t.Fatal(n, err)
		}
	}
	if b.Len() != 0 {
		t.Fatal("forwarded bytes over a gap")
	}
	if _, err := r.Write(frame(1, "a")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Write(frame(2, "b")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.accept(frame(3, "c"), true); err != nil {
		t.Fatal(err)
	}
	if b.String() != "abc" {
		t.Fatal("duplicate delivery", b.String())
	}
	if _, err := r.accept(frame(downloadWindow+4, "x"), true); !errors.Is(err, flowwire.ErrRecord) {
		t.Fatal("unbounded reorder")
	}
	if _, err := r.Write(frame(5, "")); !errors.Is(err, flowwire.ErrRecord) {
		t.Fatal("gap before end")
	}
	if _, err := r.Write(frame(4, "")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Write(frame(4, "d")); !errors.Is(err, flowwire.ErrRecord) {
		t.Fatal("accepted data after end")
	}
}

// The app stops reading after setup. No credit may be released for a byte
// it hasn't accepted, and the blocked reader must not hold the shared hub.
func TestDownloadSlowReader(t *testing.T) {
	t.Parallel()
	f, _, path, _ := datagramFixture(t, false, true)
	f.check(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := startFlow(ctx, f.client, false)
	defer c.Close()
	warmDownload(t, c, path)
	before := path.down.Load()
	sent := make(chan error, 1)
	go func() { _, err := c.Write(make([]byte, 2<<20)); sent <- err }()
	deadline := time.Now().Add(time.Second)
	for path.down.Load() == before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if path.down.Load() == before {
		t.Fatal("no download")
	}
	other := startFlow(t.Context(), f.client, false)
	defer other.Close()
	if err := roundTrip(other, 8192); err != nil {
		t.Fatal(err)
	}
	cancel()
	c.Close()
	select {
	case <-sent:
	case <-time.After(time.Second):
		t.Fatal("app write stuck")
	}
	deadline = time.Now().Add(2 * time.Second)
	for {
		count := 0
		f.client.flow.live.downloads.streams.Range(func(_, _ any) bool { count++; return true })
		if count == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("routes after cancel: %d", count)
		}
		time.Sleep(time.Millisecond)
	}
	if err := roundTrip(other, 456); err != nil {
		t.Fatal(err)
	}
}

func TestDownloadTailLoss(t *testing.T) {
	t.Parallel()
	f, _, path, _ := datagramFixture(t, false, true)
	f.check(t)
	c := startFlow(t.Context(), f.client, false)
	defer c.Close()
	warmDownload(t, c, path)
	path.dropDown.Store(true)
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if err := roundTrip(c, 325); err != nil {
		t.Fatal(err)
	}
	if path.dropDown.Load() {
		t.Fatal("data was not sent over UDP")
	}
	if err := roundTrip(c, 1); err != nil {
		t.Fatal(err)
	}
}

func TestDownloadTCPOnly(t *testing.T) {
	f, _, path, _ := datagramFixture(t, false, true)
	f.client.config.UDP = false
	f.check(t)
	c := startFlow(t.Context(), f.client, false)
	defer c.Close()
	if err := roundTrip(c, 256<<10); err != nil {
		t.Fatal(err)
	}
	if path.up.Load() != 0 || path.down.Load() != 0 {
		t.Fatal("TCP-only profile sent UDP")
	}
}

func TestDownloadMixedReorder(t *testing.T) {
	var b bytes.Buffer
	r := &downloadReceiver{local: &b}
	frame := func(i uint64, s string) []byte { return append(binary.BigEndian.AppendUint64(nil, i), s...) }
	// A lost UDP record delays a later TLS fragment. Then a delayed UDP
	// record races a TLS retransmission of the same bytes.
	for _, step := range []struct {
		id   uint64
		data string
		udp  bool
		want string
	}{
		{1, "one", false, "one"},
		{3, "three", false, "one"},
		{4, "four", true, "one"},
		{2, "two", false, "onetwothreefour"},
		{2, "two", true, "onetwothreefour"},
		{4, "four", false, "onetwothreefour"},
		{5, "", false, "onetwothreefour"},
	} {
		if _, err := r.accept(frame(step.id, step.data), step.udp); err != nil || b.String() != step.want {
			t.Fatalf("record %d output %q error %v", step.id, b.String(), err)
		}
	}
	if r.buffered != 0 || len(r.pending) != 0 || !r.ended {
		t.Fatal("incomplete drain")
	}
}

func TestDownloadReorderBudget(t *testing.T) {
	for _, limit := range []int{downloadWindow, expandedWindow} {
		r := &downloadReceiver{expanded: limit == expandedWindow, local: io.Discard}
		frame := func(i int, size int) []byte {
			rec := make([]byte, downloadPrefix+size)
			binary.BigEndian.PutUint64(rec, uint64(i))
			return rec
		}
		if _, err := r.accept(frame(limit+1, 1), true); err != flowwire.ErrRecord {
			t.Fatal("accepted record beyond window", limit, err)
		}
		if _, err := r.accept(frame(limit, 1), true); err != nil {
			t.Fatal("rejected last record", limit, err)
		}
		budget := limit * downloadPayload
		i := 2
		for r.buffered < budget {
			old := r.buffered
			size := min(flowwire.MaxPayload-downloadPrefix, budget-old)
			if _, err := r.Write(frame(i, size)); err != nil || r.buffered != old+size {
				t.Fatal("reorder accounting", r.buffered, err)
			}
			i++
		}
		if _, err := r.Write(frame(i, 1)); err != flowwire.ErrRecord || r.buffered != budget {
			t.Fatal("reorder byte cap", limit, r.buffered, err)
		}
	}
}

// UDP records 3 and 4 reach the receiver while record 2 is still in the
// TCP socket. Acknowledging either twice must never grow the window twice.
func TestDownloadCredit(t *testing.T) {
	f := downloadFlight{base: 3, next: 5, path: &downloadPath{window: initialWindow, flight: 2}, outstanding: 2, slots: make([]downloadSegment, downloadWindow)}
	for _, i := range []uint64{3, 4} {
		*f.slot(i) = downloadSegment{data: make([]byte, 1008), sent: time.Now()}
	}
	ack := func(delivered, seen uint64) {
		t.Helper()
		if err := f.acknowledge(downloadAck{delivered: delivered, seen: seen}); err != nil {
			t.Fatal(err)
		}
	}
	ack(1, 4)
	ack(1, 3)
	ack(1, 4)
	if f.path.flight != 0 || f.path.round != 2 || f.outstanding != 0 || f.next-f.base != 2 || f.base != 3 {
		t.Fatalf("premature release or double count: %d %d %d %d", f.path.round, f.outstanding, f.next, f.base)
	}
	for _, id := range []uint64{3, 4} {
		if !f.slot(id).received || len(f.slot(id).data) != 1008 {
			t.Fatal("discarded undelivered record", id)
		}
	}
	ack(1, 99)
	ack(99, 3)
	if f.path.flight != 0 || f.path.round != 2 || f.base != 3 {
		t.Fatal("accepted future acknowledgement")
	}
	ack(4, 0)
	ack(4, 3)
	if f.path.flight != 0 || f.path.round != 2 || f.base != 5 || f.next != f.base || f.outstanding != 0 {
		t.Fatal("delivery did not release the retained window exactly once")
	}
}

func TestDownloadLostRepair(t *testing.T) {
	t.Parallel()
	f, tcp, path, _ := datagramFixture(t, false, true)
	f.check(t)
	c := startFlow(t.Context(), f.client, false)
	defer c.Close()
	warmDownload(t, c, path)
	if err := roundTrip(c, 8192); err != nil {
		t.Fatal(err)
	}
	resume := make(chan struct{})
	defer close(resume)
	tcp.pause.Store(&resume)
	// Lose the only data packet and its first retransmission. No later
	// data or TCP response can help the sender detect or repair the gap.
	path.dropNext.Store(2)
	before := path.down.Load()
	c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	if err := roundTrip(c, 315); err != nil {
		t.Fatal(err)
	}
	if path.dropNext.Load() != 0 || path.down.Load()-before != 3 || f.dials.Load() != 1 {
		t.Fatal("expected exactly two repairs on the same stream")
	}
}

func TestDownloadLostAcknowledgements(t *testing.T) {
	f := downloadFlight{path: &downloadPath{window: 10, flight: 6}, base: 31, next: 37, outstanding: 6, slots: make([]downloadSegment, downloadWindow)}
	for i := f.base; i < f.next; i++ {
		f.slot(i).sent = time.Now()
	}
	// Only the ACK for 36 arrives. It also confirms 32, 33, 34, 35.
	// Earlier numbers in the receipt history belong to freed slots.
	f.slot(31).repairs = 1
	for range 2 {
		if err := f.acknowledge(downloadAck{delivered: 30, seen: 36, history: ^uint64(1 << 5)}); err != nil {
			t.Fatal(err)
		}
	}
	if f.outstanding != 1 || f.path.flight != 1 || f.base != 31 || f.slot(31).received || f.path.round != 5 {
		t.Fatal("incorrect selective credit")
	}
	if err := f.acknowledge(downloadAck{delivered: 36, seen: 31}); err != nil {
		t.Fatal(err)
	}
	if f.base != 37 || f.outstanding != 0 || f.path.flight != 0 || f.path.round != 6 {
		t.Fatal("delivery did not clear retained records")
	}
}

type downloadWrites struct {
	bytes.Buffer
	calls int
}

func (w *downloadWrites) Write(p []byte) (int, error) {
	w.calls++
	return w.Buffer.Write(p)
}

func TestDownloadGapCoalescing(t *testing.T) {
	var w downloadWrites
	r := downloadReceiver{local: &w, expanded: true}
	var want bytes.Buffer
	for id := 1; id <= expandedWindow; id++ {
		data := bytes.Repeat([]byte{byte(id)}, downloadPayload)
		want.Write(data)
		if id == 1 {
			continue
		}
		if _, err := r.accept(append(binary.BigEndian.AppendUint64(nil, uint64(id)), data...), true); err != nil {
			t.Fatal(id, err)
		}
	}
	if w.calls != 0 {
		t.Fatal("advanced before repair")
	}
	frame := append(binary.BigEndian.AppendUint64(nil, 1), want.Bytes()[:downloadPayload]...)
	if n, err := r.accept(frame, true); err != nil || n != expandedWindow || len(r.pending) != 0 || r.buffered != 0 {
		t.Fatal(n, err, r.buffered)
	}
	if !bytes.Equal(w.Bytes(), want.Bytes()) || w.calls > expandedWindow/10 {
		t.Fatal("incorrect batch", w.Len(), w.calls)
	}
}
