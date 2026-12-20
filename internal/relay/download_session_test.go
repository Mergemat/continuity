package relay

import (
	"context"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func routeCount(m *sync.Map) int {
	n := 0
	m.Range(func(_, _ any) bool { n++; return true })
	return n
}

func TestDownloadSessionConcurrent(t *testing.T) {
	f, _, path, hub := datagramFixture(t, false, true)
	f.check(t)
	first := f.client.flow.live.downloads
	if first == nil || !first.expanded || !first.history {
		t.Fatal("missing session")
	}
	warm := startFlow(t.Context(), f.client, false)
	defer warm.Close()
	warmDownload(t, warm, path)
	for range 3 {
		if err := f.client.Check(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if f.client.flow.live.downloads != first {
		t.Fatal("health check replaced UDP socket")
	}
	const count = 12
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	start := make(chan struct{})
	done := make(chan error, count)
	for i := range count {
		go func() {
			<-start
			c := startFlow(ctx, f.client, false)
			defer c.Close()
			for j := range 8 {
				if err := roundTrip(c, 3000+i*61+j*113); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
	}
	close(start)
	for range count {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if f.handshakes.Load() != 1 || f.dials.Load() != count+1 || path.probes.Load() != 1 || routeCount(&hub.routes) != 1 || routeCount(&path.sources) != 1 {
		t.Fatalf("sessions=%d destinations=%d probes=%d routes=%d sources=%d", f.handshakes.Load(), f.dials.Load(), path.probes.Load(), routeCount(&hub.routes), routeCount(&path.sources))
	}
	if path.down.Load() < count+3 {
		t.Fatal("no shared UDP data")
	}
	cancel()
	warm.Close()
	f.client.Close()
	select {
	case <-first.done:
	case <-time.After(2 * time.Second):
		t.Fatal("UDP reader survived TLS close")
	}
	until := time.Now().Add(2 * time.Second)
	for routeCount(&hub.routes) != 0 || routeCount(&first.streams) != 0 {
		if time.Now().After(until) {
			t.Fatalf("gateway routes=%d client streams=%d", routeCount(&hub.routes), routeCount(&first.streams))
		}
		time.Sleep(time.Millisecond)
	}
}

func TestDownloadSessionRevalidate(t *testing.T) {
	f, _, path, hub := datagramFixture(t, true, true)
	f.check(t)
	c := startFlow(t.Context(), f.client, false)
	defer c.Close()
	if err := roundTrip(c, 450); err != nil {
		t.Fatal(err)
	}
	s := f.client.flow.live.downloads
	if s == nil {
		t.Fatal("missing socket")
	}
	path.blocked.Store(false)
	s.link.nextProbe.Store(0)
	next := startFlow(t.Context(), f.client, false)
	defer next.Close()
	warmDownload(t, next, path)
	before := path.down.Load()
	if err := roundTrip(c, 400); err != nil {
		t.Fatal(err)
	}
	if path.down.Load() <= before || path.probes.Load() != 2 || routeCount(&hub.routes) != 1 {
		t.Fatal("existing stream did not reuse revalidated session")
	}
}

func TestDownloadLostFirstChallenge(t *testing.T) {
	f, _, path, _ := datagramFixture(t, false, true)
	path.dropDown.Store(true)
	f.check(t)
	c := startFlow(t.Context(), f.client, false)
	defer c.Close()
	if err := roundTrip(c, 64); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for f.client.flow.live.downloads.expires.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("lost challenge stalled active stream")
		}
		time.Sleep(time.Millisecond)
	}
	before := path.down.Load()
	if err := roundTrip(c, 256); err != nil {
		t.Fatal(err)
	}
	if path.probes.Load() != 2 || path.down.Load() <= before || f.dials.Load() != 1 {
		t.Fatal("failed to resume UDP on the original stream")
	}
}

func TestDownloadReplayOnlyGaps(t *testing.T) {
	f := downloadFlight{base: 17, next: 529, slots: make([]downloadSegment, downloadWindow)}
	for id := f.base; id < f.next; id++ {
		slot := f.slot(id)
		slot.received = id != 17 && id != 527
		if !slot.received {
			slot.data = append(make([]byte, downloadPrefix), byte(id))
		}
	}
	var sent []uint64
	err := f.replayMissing(func(id uint64, b []byte) error {
		if len(b) != 1 || b[0] != byte(id) {
			t.Fatal("incorrect repair")
		}
		sent = append(sent, id)
		return nil
	})
	if err != nil || len(sent) != 2 || sent[0] != 17 || sent[1] != 527 || f.base != f.next {
		t.Fatal("replayed confirmed records", sent, err)
	}
}

func TestDownloadAckBatch(t *testing.T) {
	f, _, path, _ := datagramFixture(t, false, true)
	f.check(t)
	c := startFlow(t.Context(), f.client, false)
	defer c.Close()
	warmDownload(t, c, path)
	if err := roundTrip(c, 16000); err != nil {
		t.Fatal(err)
	}
	time.Sleep(25 * time.Millisecond)
	before := path.up.Load()
	if err := roundTrip(c, 256<<10); err != nil {
		t.Fatal(err)
	}
	time.Sleep(25 * time.Millisecond)
	sent := path.up.Load() - before
	if sent < 16 || sent > 110 {
		t.Fatal("unexpected feedback count", sent)
	}
	before = path.up.Load()
	if err := roundTrip(c, 47); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(150 * time.Millisecond)
	for path.up.Load() == before {
		if time.Now().After(deadline) {
			t.Fatal("last receipt held until more traffic")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestDownloadSessionBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := downloadSession{link: &datagramLink{since: time.Now()}}
		s.path.expanded, s.path.history = true, true
		open := func(id string, want bool) {
			t.Helper()
			req := httptest.NewRequest("POST", "/flow", nil)
			req.Header.Set(streamHeader, id)
			w := httptest.NewRecorder()
			sender, release := s.add(w, req)
			defer release()
			if (sender != nil) != want || (w.Header().Get(streamHeader) == id) != want || !want && routeCount(&s.streams) != 0 {
				t.Fatal("unexpected stream grant", id, w.Header())
			}
		}
		s.path.abandon(0, false)
		open("1", true)
		s.path.abandon(0, true)
		open("2", false)
		time.Sleep(sessionIdle - time.Millisecond)
		open("3", false)
		time.Sleep(time.Millisecond)
		open("4", true)
	})
}

func TestDownloadSessionRevalidation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := downloadPath{expanded: true, history: true, window: 100}
		p.abandon(0, true)
		now := time.Now()
		for _, start := range []time.Time{now.Add(-time.Millisecond), now.Add(999 * time.Millisecond)} {
			p.validatedAt(start, start.Add(75*time.Millisecond))
			if p.available(start.Add(75 * time.Millisecond)) {
				t.Fatal("early or stale challenge lifted backoff")
			}
		}
		start := now.Add(time.Second)
		p.validatedAt(start, start.Add(400*time.Millisecond))
		if p.available(start.Add(400 * time.Millisecond)) {
			t.Fatal("slow challenge lifted backoff")
		}
		start = start.Add(datagramLease)
		p.validatedAt(start, start.Add(75*time.Millisecond))
		if !p.available(start.Add(75*time.Millisecond)) || p.current() != initialWindow || p.base != 0 {
			t.Fatal("fresh validation should only restore admission")
		}
	})
}

func TestDownloadRecheckBudget(t *testing.T) {
	state := downloadTLS(t)
	synctest.Test(t, func(t *testing.T) {
		link, err := newDatagram(state, [16]byte{110}, false)
		if err != nil {
			t.Fatal(err)
		}
		c := downloadClient{link: link, done: make(chan struct{})}
		defer close(c.done)
		c.expires.Store(int64(sessionIdle / 2))
		var sent atomic.Int64
		link.send = func([]byte) error { sent.Add(1); return nil }
		c.probe(false)
		if sent.Load() != 0 {
			t.Fatal("rechecked healthy socket")
		}
		for range 24 {
			go c.probe(true)
		}
		synctest.Wait()
		if sent.Load() != 1 {
			t.Fatal(sent.Load())
		}
		// A lease from before the withheld grant cannot acknowledge this check.
		time.Sleep(501 * time.Millisecond)
		if sent.Load() != 2 {
			t.Fatal("missing retry", sent.Load())
		}
		c.expires.Store(int64(time.Since(link.since) + sessionIdle/2))
		time.Sleep(datagramLease)
		c.probe(true)
		if sent.Load() != 3 {
			t.Fatal(sent.Load())
		}
	})
}

func TestDownloadRestoreAfterStall(t *testing.T) {
	t.Run("immediate", func(t *testing.T) { checkRestoreAfterStall(t, 0, 4) })
	t.Run("after-quiet-period", func(t *testing.T) { checkRestoreAfterStall(t, 1100*time.Millisecond, 2) })
}

func checkRestoreAfterStall(t *testing.T, delay time.Duration, probes int64) {
	t.Parallel()
	f, _, path, _ := datagramFixture(t, false, true)
	f.check(t)
	first := startFlow(t.Context(), f.client, false)
	defer first.Close()
	warmDownload(t, first, path)
	path.blocked.Store(true)
	if err := roundTrip(first, 32768); err != nil {
		t.Fatal(err)
	}
	// The client still has a valid lease, but the sender has backed off.
	path.blocked.Store(false)
	time.Sleep(delay)
	client := f.client.flow.live.downloads
	client.link.nextProbe.Store(0)
	before := client.expires.Load()
	second := startFlow(t.Context(), f.client, false)
	defer second.Close()
	if err := roundTrip(second, 512); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for client.expires.Load() == before {
		if time.Now().After(deadline) {
			t.Fatal("withheld grant did not revalidate")
		}
		time.Sleep(time.Millisecond)
	}
	count := path.down.Load()
	third := startFlow(t.Context(), f.client, false)
	defer third.Close()
	if err := roundTrip(third, 4096); err != nil {
		t.Fatal(err)
	}
	if path.down.Load() <= count || path.probes.Load() != probes || f.handshakes.Load() != 1 || f.dials.Load() != 3 {
		t.Fatal("unexpected recovery", count, path.down.Load(), path.probes.Load(), f.handshakes.Load(), f.dials.Load())
	}
}
