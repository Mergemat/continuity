package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"
)

// Hold bytes after the gateway has flushed them. Unlike pausing Write,
// this models a delayed TCP segment while the UDP path still works.
type heldReplies struct {
	net.Listener
	mu      sync.Mutex
	hold    bool
	conn    net.Conn
	pending bytes.Buffer
}
type heldConn struct {
	net.Conn
	owner *heldReplies
}

func (l *heldReplies) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return heldConn{c, l}, nil
}

func (c heldConn) Write(p []byte) (int, error) {
	l := c.owner
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hold {
		l.conn = c.Conn
		return l.pending.Write(p)
	}
	return c.Conn.Write(p)
}

func (l *heldReplies) release(t *testing.T) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hold = false
	if l.pending.Len() == 0 {
		t.Fatal("no delayed HTTP response")
	}
	if _, err := l.pending.WriteTo(l.conn); err != nil {
		t.Fatal(err)
	}
}

func delayedFixture(t *testing.T) (*fixture, *heldReplies) {
	t.Helper()
	l := &heldReplies{Listener: listenTest(t)}
	hub := &datagramHub{socket: udpLoopback(t, l.Addr().String()), downloads: true}
	f := fixtureWithHub(t, l, 16, nil, nil, hub)
	f.check(t)
	d := f.client.flow.live.downloads
	deadline := time.Now().Add(2 * time.Second)
	for d == nil || d.expires.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("unvalidated path")
		}
		time.Sleep(time.Millisecond)
	}
	l.mu.Lock()
	l.hold = true
	l.mu.Unlock()
	return f, l
}

func TestDownloadBeforeDelayedHeaders(t *testing.T) {
	t.Parallel()
	f, l := delayedFixture(t)
	c := startFlow(t.Context(), f.client, false)
	defer c.Close()
	c.SetDeadline(time.Now().Add(1200 * time.Millisecond))
	start := time.Now()
	for _, size := range []int{1700, 4096, 65536} {
		if err := roundTrip(c, size); err != nil {
			var queued int
			f.client.flow.live.downloads.streams.Range(func(_, v any) bool { queued += len(v.(*downloadInbox).queue); return true })
			t.Fatalf("%d byte echo with delayed headers, %d packets queued: %v", size, queued, err)
		}
	}
	t.Log("three exchanges with headers held", time.Since(start))
	l.release(t)
	if err := roundTrip(c, 5000); err != nil {
		t.Fatal(err)
	}
	if f.handshakes.Load() != 1 || f.dials.Load() != 1 {
		t.Fatal("redialed during stall")
	}
}

// A delayed response header can outlive the shorter pending-OPEN
// watchdog. It must not close a stream already carrying application data.
func TestDownloadDelayedHeaderWatchdog(t *testing.T) {
	t.Parallel()
	f, l := delayedFixture(t)
	path := f.client.flow.live
	c := startFlow(t.Context(), f.client, false)
	defer c.Close()
	delay, timeout := path.probeWindow()
	until := time.Now().Add(delay + timeout + 300*time.Millisecond)
	c.SetDeadline(until.Add(time.Second))
	for time.Now().Before(until) {
		if err := roundTrip(c, 512); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if path.h.Err() != nil || path.serving.Load() != 1 {
		t.Fatal("lost active stream", path.h.Err(), path.serving.Load())
	}
	l.release(t)
	if err := roundTrip(c, 1024); err != nil {
		t.Fatal(err)
	}
}

func TestReceiptRequiresRecordOne(t *testing.T) {
	for _, decision := range []string{"data", "plain", "retired"} {
		t.Run(decision, func(t *testing.T) {
			path := new(flowPathConn)
			q := downloadInbox{path: path, ready: make(chan struct{})}
			packet := func(seq uint64, n int) []byte {
				return append(binary.BigEndian.AppendUint64(nil, seq), make([]byte, n)...)
			}
			for _, p := range [][]byte{nil, packet(0, 1), packet(1, 0), packet(1, downloadPayload+1), packet(2, 20), packet(parityBit|1, 20)} {
				q.receipt(p)
				select {
				case <-q.ready:
					t.Fatal("invalid grant")
				default:
				}
			}
			switch decision {
			case "plain":
				if !q.decide(false) {
					t.Fatal("missing plain fallback")
				}
			case "retired":
				q.retire()
			}
			for range 2 {
				q.receipt(packet(1, downloadPayload))
			}
			if decision == "retired" {
				select {
				case <-q.ready:
					t.Fatal("late packet released upload")
				default:
				}
			} else {
				ordered := decision == "data"
				if !q.decide(ordered) || q.decide(!ordered) || q.ordered != ordered {
					t.Fatal("conflicting late headers")
				}
				if ordered && path.serving.Load() != 1 {
					t.Fatal("wrong stream count")
				}
				q.retire()
			}
			if path.serving.Load() != 0 {
				t.Fatal("leaked stream")
			}
		})
	}
}

func TestCancelBeforeDelayedHeaders(t *testing.T) {
	t.Parallel()
	f, l := delayedFixture(t)
	path := f.client.flow.live
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := startFlow(ctx, f.client, false)
	defer c.Close()
	if err := roundTrip(c, 1024); err != nil {
		t.Fatal(err)
	}
	cancel()
	deadline := time.Now().Add(time.Second)
	for path.serving.Load() != 0 || routeCount(&path.downloads.streams) > 0 {
		if time.Now().After(deadline) {
			t.Fatal("cancelled stream retained until HTTP response")
		}
		time.Sleep(time.Millisecond)
	}
	l.release(t)
	next := startFlow(t.Context(), f.client, false)
	defer next.Close()
	if err := roundTrip(next, 4096); err != nil {
		t.Fatal(err)
	}
	if f.dials.Load() != 2 || f.handshakes.Load() != 1 {
		t.Fatal("cancellation affected another stream")
	}
}
