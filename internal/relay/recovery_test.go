package relay

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/ports"
)

// An existing TCP flow can lose its return path while the same address
// still accepts new connections. Pause only the original server writer.
type firstPaused struct {
	*silentListener
	accepts atomic.Int64
}

func (l *firstPaused) Accept() (net.Conn, error) {
	if l.accepts.Add(1) == 1 {
		return l.silentListener.Accept()
	}
	return l.Listener.Accept()
}

func TestNewFlowsDuringReturnPathStall(t *testing.T) {
	testReturnPathStall(t, true)
}

// After an idle period the first OPEN can reach the gateway without
// receiving headers. New traffic must not wait for that OPEN to expire.
func TestNewFlowsDuringFirstOpenStall(t *testing.T) {
	testReturnPathStall(t, false)
}

func testReturnPathStall(t *testing.T, established bool) {
	t.Parallel()
	l := &firstPaused{silentListener: &silentListener{Listener: listenTest(t)}}
	f := fixtureOn(t, l, 32, nil)
	f.check(t)
	first := f.client.flow.live
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	if !established {
		l.pause.Store(&resume)
	}
	old := startFlow(t.Context(), f.client, false)
	defer old.Close()
	if established {
		if err := roundTrip(old, 256); err != nil {
			t.Fatal(err)
		}
		l.pause.Store(&resume)
	}
	old.SetDeadline(time.Now().Add(14 * time.Second))
	stalled := make(chan error, 1)
	go func() { stalled <- roundTrip(old, 512) }()
	timeout := time.Now().Add(quietDelay + 4*time.Second)
	for {
		first.mu.Lock()
		checking := first.probe != nil && time.Since(first.probe.started) >= time.Second
		first.mu.Unlock()
		if checking {
			break
		}
		if time.Now().After(timeout) {
			t.Fatal("did not reach recovery window")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if (first.serving.Load() > 0) != established {
		t.Fatal("unexpected stream state before recovery")
	}
	if f.handshakes.Load() != 1 {
		t.Fatal("opened a speculative connection without demand")
	}
	const clients = 12
	results := make(chan error, clients)
	start := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	for i := range clients {
		go func() {
			c := startFlow(ctx, f.client, i%2 == 0)
			defer c.Close()
			c.SetDeadline(start.Add(2 * time.Second))
			results <- roundTrip(c, 512)
		}()
	}
	var successes int
	for range clients {
		if <-results == nil {
			successes++
		}
	}
	t.Logf("%d/%d new exchanges completed in %v with %d handshakes", successes, clients, time.Since(start), f.handshakes.Load())
	if successes != clients {
		t.Fatal("new requests stuck behind an unrelated connection")
	}
	if first.h.Err() != nil {
		t.Fatal("closed the original flow early")
	}
	release()
	if err := <-stalled; err != nil {
		t.Fatal("original response lost", err)
	}
	if err := roundTrip(old, 128); err != nil {
		t.Fatal("resumed stream broken", err)
	}
	old.Close()
	deadline := time.Now().Add(2 * time.Second)
	for first.h.Err() == nil && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if first.h.Err() == nil {
		t.Fatal("kept an idle second connection")
	}
	if err := f.client.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.handshakes.Load() != 2 || f.dials.Load() != clients+1 {
		t.Fatalf("handshakes %d, opens %d", f.handshakes.Load(), f.dials.Load())
	}
}

// Hold the second handshake so cancellation, shutdown and a late reply
// race the actual TLS connection, not a simulated success flag.
func TestRecoveryHandshake(t *testing.T) {
	for _, mode := range []string{"reply", "cancel", "close", "denied", "changed grant", "old closed"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			handshake, unblock := make(chan struct{}), make(chan struct{})
			finish := sync.OnceFunc(func() { close(unblock) })
			defer finish()
			var count atomic.Int64
			l := &firstPaused{silentListener: &silentListener{Listener: listenTest(t)}}
			f := fixtureWithHello(t, l, 8, nil, func(*tls.ClientHelloInfo) (*tls.Config, error) {
				if count.Add(1) == 2 {
					close(handshake)
					<-unblock
					if mode == "denied" {
						return nil, ErrDenied
					}
				}
				return nil, nil
			})
			f.check(t)
			first := f.client.flow.live
			c := startFlow(t.Context(), f.client, true)
			defer c.Close()
			if err := roundTrip(c, 64); err != nil {
				t.Fatal(err)
			}
			resume := make(chan struct{})
			release := sync.OnceFunc(func() { close(resume) })
			defer release()
			l.pause.Store(&resume)
			ageProbe(t, f.client, first)
			grant := f.client.grant.Load()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			fresh := startFlow(ctx, f.client, false)
			defer fresh.Close()
			result := make(chan error, 1)
			go func() { result <- roundTrip(fresh, 64) }()
			select {
			case <-handshake:
			case <-time.After(2 * time.Second):
				t.Fatal("no recovery handshake")
			}
			switch mode {
			case "reply":
				release()
			case "cancel":
				cancel()
			case "close":
				go f.client.Close()
			case "denied":
				finish()
			case "changed grant":
				// A replacement must match the port set already installed by the core.
				changed, err := ports.Parse("8443", "")
				if err != nil {
					t.Fatal(err)
				}
				f.client.grant.Store(&changed)
				finish()
			case "old closed":
				first.h.Close()
				finish()
			}
			select {
			case err := <-result:
				wantOK := mode == "reply" || mode == "old closed"
				if (err == nil) != wantOK {
					t.Fatalf("unexpected recovery result %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("pending open stuck during", mode)
			}
			finish()
			if mode == "denied" || mode == "changed grant" {
				if path, err := f.client.acquireFlow(t.Context(), false); err == nil || path != nil {
					t.Fatal("queued request bypassed failed recovery")
				}
				if count.Load() != 2 {
					t.Fatal("repeated a rejected handshake")
				}
				f.client.grant.Store(grant)
			}
			release()
			if mode == "cancel" {
				next := startFlow(t.Context(), f.client, false)
				defer next.Close()
				if err := roundTrip(next, 128); err != nil {
					t.Fatal(err)
				}
			}
			if mode != "close" && mode != "old closed" {
				if err := roundTrip(c, 64); err != nil {
					t.Fatal("damaged original path", err)
				}
			}
			want := int64(1)
			if mode == "reply" || mode == "cancel" || mode == "old closed" {
				want++
			}
			if f.dials.Load() != want {
				t.Fatalf("got %d destination opens, want %d", f.dials.Load(), want)
			}
		})
	}
}

func ageProbe(t *testing.T, client *Native, path *flowPathConn) {
	t.Helper()
	// The full timer path is exercised by TestNewFlowsDuringReturnPathStall.
	// Here start a real shared check and advance only its recorded start.
	go func() { path.mu.Lock(); client.startProbeLocked(path, nil, establishedTimeout) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		path.mu.Lock()
		p := path.probe
		if p != nil {
			p.started = time.Now().Add(-4 * time.Second)
		}
		path.mu.Unlock()
		if p != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no probe")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestRecoveryDoesNotStackConnections(t *testing.T) {
	t.Parallel()
	later := &silentListener{Listener: listenTest(t)}
	l := &firstPaused{silentListener: &silentListener{Listener: later}}
	f := fixtureOn(t, l, 8, nil)
	f.check(t)
	first := f.client.flow.live
	pause := func(l *silentListener) {
		resume := make(chan struct{})
		l.pause.Store(&resume)
		t.Cleanup(func() { close(resume) })
	}
	for _, listener := range []*silentListener{l.silentListener, later} {
		c := startFlow(t.Context(), f.client, false)
		defer c.Close()
		if err := roundTrip(c, 128); err != nil {
			t.Fatal(err)
		}
		pause(listener)
		ageProbe(t, f.client, f.client.flow.live)
	}
	second := f.client.flow.live
	if first == second {
		t.Fatal("no replacement")
	}
	path, err := f.client.acquireFlow(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	f.client.flow.releasePath(path)
	if path != second || f.handshakes.Load() != 2 {
		t.Fatal("stacked a third socket")
	}
	f.client.Close()
	if first.h.Err() == nil || second.h.Err() == nil {
		t.Fatal("shutdown left a connection open")
	}
}

// The last established stream can leave while an earlier OPEN is
// waiting for response headers. That OPEN still owns the old socket.
func TestRecoveryRetainsPendingOpen(t *testing.T) {
	t.Parallel()
	l := &firstPaused{silentListener: &silentListener{Listener: listenTest(t)}}
	f := fixtureOn(t, l, 8, nil)
	f.check(t)
	first := f.client.flow.live
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	established := startFlow(ctx, f.client, false)
	defer established.Close()
	if err := roundTrip(established, 64); err != nil {
		t.Fatal(err)
	}
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	l.pause.Store(&resume)
	pending := startFlow(t.Context(), f.client, false)
	defer pending.Close()
	reply := make(chan error, 1)
	go func() { reply <- roundTrip(pending, 64) }()
	deadline := time.Now().Add(2 * time.Second)
	for f.dials.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("pending OPEN did not reach gateway")
		}
		time.Sleep(time.Millisecond)
	}
	ageProbe(t, f.client, first)
	next := startFlow(t.Context(), f.client, false)
	defer next.Close()
	if err := roundTrip(next, 64); err != nil {
		t.Fatal(err)
	}
	cancel()
	flow := f.client.flow
	for {
		flow.gate <- struct{}{}
		retained := first.users == 1 && flow.draining == first
		<-flow.gate
		if retained {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("lost the unacknowledged OPEN")
		}
		time.Sleep(time.Millisecond)
	}
	release()
	if err := <-reply; err != nil {
		t.Fatal(err)
	}
	if f.dials.Load() != 3 || f.handshakes.Load() != 2 {
		t.Fatal("replayed or replaced a pending OPEN")
	}
}

func TestRefreshSlowPath(t *testing.T) {
	f := newFixture(t, 4, nil)
	f.check(t)
	client := f.client
	flow := client.flow
	old := flow.live
	acquire := func() *flowPathConn {
		t.Helper()
		p, err := client.acquireFlow(t.Context(), false)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	hold := acquire()
	old.slowAt = time.Now()
	peer := acquire()
	if hold != old || peer != old {
		t.Fatal("replaced an owned connection")
	}
	flow.releasePath(hold)
	flow.releasePath(peer)
	if err := client.Check(t.Context()); err != nil || flow.live != old {
		t.Fatal("health check switched paths", err)
	}
	fresh := acquire()
	flow.releasePath(fresh)
	if fresh == old || f.handshakes.Load() != 2 || f.dials.Load() != 0 {
		t.Fatal("expected only a new grant")
	}
	fresh.slowAt = time.Now()
	next := acquire()
	flow.releasePath(next)
	if next != fresh || f.handshakes.Load() != 2 {
		t.Fatal("ignored cooldown")
	}
	c := startFlow(t.Context(), client, false)
	defer c.Close()
	if err := roundTrip(c, 256); err != nil || f.dials.Load() != 1 {
		t.Fatal(err, f.dials.Load())
	}
}

func TestRefreshSlowPathDenial(t *testing.T) {
	var calls atomic.Int64
	f := fixtureWithHello(t, listenTest(t), 4, nil, func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if calls.Add(1) > 1 {
			return nil, ErrDenied
		}
		return nil, nil
	})
	f.check(t)
	old := f.client.flow.live
	old.slowAt = time.Now()
	if path, err := f.client.acquireFlow(t.Context(), false); err == nil || path != nil || f.dials.Load() != 0 {
		t.Fatal("submitted a destination after denied authentication")
	}
}

// A timed-out replacement leaves the same impaired session in service.
// A second failed download after a full idle interval is fresh evidence.
func TestRefreshAfterSecondFailure(t *testing.T) {
	t.Parallel()
	l := &silentListener{Listener: listenTest(t)}
	f := fixtureOn(t, l, 8, nil)
	f.check(t)
	client := f.client
	flow := client.flow
	old := flow.live
	acquire := func() *flowPathConn {
		t.Helper()
		p, err := client.acquireFlow(t.Context(), false)
		if err != nil {
			t.Fatal(err)
		}
		flow.releasePath(p)
		return p
	}
	old.slowAt = time.Now()
	l.drop.Store(true)
	if acquire() != old {
		t.Fatal("timed-out candidate replaced the session")
	}
	l.drop.Store(false)
	old.slowAt = time.Now()
	if acquire() != old {
		t.Fatal("retried immediately")
	}
	flow.refreshAfter = flow.refreshAfter.Add(-sessionIdle - time.Second)
	if acquire() != old {
		t.Fatal("reused prior evidence")
	}
	old.slowAt = time.Now()
	if acquire() == old || f.dials.Load() != 0 {
		t.Fatal("ignored new failure or opened a destination")
	}
}

// The next request can arrive while an impaired download still owns
// its stream. Preserve the original until its last owner releases it.
func TestSlowDownloadHandoff(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 8, nil)
	f.check(t)
	client := f.client
	flow := client.flow
	old, err := client.acquireFlow(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	q := downloadInbox{path: old}
	r, stop := q.start(t.Context(), new(downloadSink))
	defer stop()
	record := func(id uint64) []byte { return binary.BigEndian.AppendUint64(nil, id) }
	if _, err := r.accept(append(record(1), 1), true); err != nil {
		t.Fatal(err)
	}
	// Place nine TLS records half a second apart without sleeping.
	for id := uint64(2); id <= 10; id++ {
		if id > 2 {
			r.lastWrite = r.lastWrite.Add(-500 * time.Millisecond)
		}
		if _, err := r.Write(append(record(id), make([]byte, 8192)...)); err != nil {
			t.Fatal(err)
		}
	}
	next, err := client.acquireFlow(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	if next == old || flow.draining != old || old.h.Err() != nil || f.handshakes.Load() != 2 || f.dials.Load() != 0 {
		t.Fatal("slow session reused or interrupted", f.handshakes.Load(), f.dials.Load())
	}
	extra, err := client.acquireFlow(t.Context(), false)
	if err != nil || extra != next {
		t.Fatal("third connection", err)
	}
	flow.releasePath(extra)
	flow.releasePath(next)
	if old.h.Err() != nil {
		t.Fatal("closed before release")
	}
	flow.releasePath(old)
	if flow.draining != nil || old.h.Err() == nil {
		t.Fatal("did not close drained path")
	}
}

func TestSlowDownloadRecoversBeforeHandoff(t *testing.T) {
	path := new(flowPathConn)
	r := downloadReceiver{local: new(downloadSink), path: path, sawUDP: true, orderedBytes: 65536, readWait: 5 * time.Second}
	write := func(id uint64) {
		if _, err := r.Write(append(binary.BigEndian.AppendUint64(nil, id), make([]byte, 16000)...)); err != nil {
			t.Fatal(err)
		}
	}
	write(1)
	if path.activeSlow.Load() != &r {
		t.Fatal("no active evidence")
	}
	for id := uint64(2); id <= 42; id++ {
		write(id)
	}
	if path.activeSlow.Load() != nil {
		t.Fatal("retained evidence after throughput recovered")
	}
}

func TestStartupBudget(t *testing.T) {
	for _, tc := range []struct{ elapsed, floor, want time.Duration }{
		{420, 65, 0}, {500, 70, 0}, {900, 280, 0}, {780, 75, 520}, {3000, 90, 1000}, {800, 0, 0},
	} {
		if got := startupBudget(tc.elapsed*time.Millisecond, tc.floor*time.Millisecond); got != tc.want*time.Millisecond {
			t.Errorf("elapsed %d ms, floor %d ms: %v", tc.elapsed, tc.floor, got)
		}
	}
}

// Hold the first TLS response. The second preflight can replace the
// candidate, time out, or fail authentication. Neither opens a destination.
func TestSlowStartup(t *testing.T) {
	for _, mode := range []string{"faster", "timeout", "denied", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			var hellos atomic.Int32
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			f := fixtureWithHello(t, listenTest(t), 4, nil, func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				switch hellos.Add(1) {
				case 1:
					time.Sleep(secondConnectDelay + 50*time.Millisecond)
				case 2:
					switch mode {
					case "cancel":
						cancel()
					case "denied":
						return nil, ErrDenied
					case "timeout":
						select {
						case <-h.Context().Done():
						case <-time.After(800 * time.Millisecond):
						}
					}
				}
				return nil, nil
			})
			err := f.client.Check(ctx)
			if hellos.Load() != 2 || f.dials.Load() != 0 {
				t.Fatal("unexpected startup work", hellos.Load(), f.dials.Load(), err)
			}
			if mode == "denied" || mode == "cancel" {
				if err == nil || f.client.flow.live != nil {
					t.Fatal("installed rejected session", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			live := f.client.flow.live
			if err := f.client.Check(ctx); err != nil || live != f.client.flow.live || hellos.Load() != 2 {
				t.Fatal("unexpected recheck", err)
			}
			c := startFlow(ctx, f.client, false)
			defer c.Close()
			if err := roundTrip(c, 256); err != nil || f.dials.Load() != 1 || hellos.Load() != 2 {
				t.Fatal("unusable startup session", err, f.dials.Load())
			}
		})
	}
}

func TestIdleRefreshAfterReorderedDownload(t *testing.T) {
	f := newFixture(t, 4, nil)
	f.check(t)
	n := f.client
	old := n.flow.live
	// Earlier traffic was healthy. A severe recent loss would not
	// have crossed a connection-lifetime percentage threshold.
	start := deliverySample{received: 20 << 20, reordered: 300, valid: true}
	end := start
	old.delivery = func() deliverySample { return end }
	old.noteDelivery(start, 3*time.Second)
	end.received += 256 << 10
	end.reordered += 200 << 10
	old.noteDelivery(start, 200*time.Millisecond)
	old.noteDelivery(start, sessionIdle)
	old.noteDelivery(end, 3*time.Second)
	if !old.slowAt.IsZero() {
		t.Fatal("stale or insufficient evidence")
	}
	old.noteDelivery(start, 3*time.Second)
	if err := n.Check(t.Context()); err != nil || n.flow.live != old {
		t.Fatal("health check displaced old path", err)
	}
	next, err := n.acquireFlow(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer n.flow.releasePath(next)
	if next == old || f.dials.Load() != 0 || f.handshakes.Load() != 2 {
		t.Fatal("expected one fresh grant before next open")
	}
}

func TestDeliveryThreshold(t *testing.T) {
	start := deliverySample{received: 1 << 20, reordered: 900 << 10, valid: true}
	for _, tc := range []struct {
		received, reordered uint64
		bad                 bool
	}{
		{8192, 8192, false}, {128 << 10, 64 << 10, false}, {1 << 20, 900 << 10, true}, {1 << 20, 0, false},
	} {
		end := deliverySample{received: start.received + tc.received, reordered: start.reordered + tc.reordered, valid: true}
		if end.impairedSince(start) != tc.bad || start.impairedSince(end) || end.impairedSince(deliverySample{}) {
			t.Fatal(tc)
		}
	}
}
