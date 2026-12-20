package relay

import (
	"io"
	"testing"
	"time"
)

func TestDownloadSharedBudget(t *testing.T) {
	var path downloadPath
	now := time.Now()
	for i := 0; i < initialWindow; i++ {
		if ch, d := path.reserve(now); ch != nil || d != 0 {
			t.Fatalf("cold grant %d blocked", i)
		}
	}
	blocked, d := path.reserve(now)
	if blocked == nil || d != 0 {
		t.Fatal("another stream bypassed aggregate limit")
	}
	path.delivered(300*time.Millisecond, false)
	select {
	case <-blocked:
	default:
		t.Fatal("ACK did not release waiting sender")
	}
	for range initialWindow - 1 {
		path.delivered(300*time.Millisecond, false)
	}
	if path.current() != 2*initialWindow || path.flight != 0 {
		t.Fatal("lost capacity across streams")
	}
	now = now.Add(time.Second)
	for i := 0; i < 8; i++ {
		if ch, d := path.reserve(now); ch != nil || d != 0 {
			t.Fatalf("warm grant %d blocked", i)
		}
	}
	if ch, d := path.reserve(now); ch != nil || d <= 0 {
		t.Fatal("sent whole warm window as a single burst")
	}
	path.abandon(8, false)
	if path.flight != 0 || path.current() != 2*initialWindow {
		t.Fatal("cancellation leaked credit or reset path")
	}
	for range 2 * initialWindow {
		now = now.Add(time.Second)
		if ch, d := path.reserve(now); ch != nil || d != 0 {
			t.Fatal("pacing did not expire")
		}
		path.delivered(600*time.Millisecond, false)
	}
	if path.current() >= 2*initialWindow {
		t.Fatal("sustained queue delay did not reduce window")
	}
	path.reserve(now.Add(sessionIdle))
	if path.current() != initialWindow || path.base != 0 {
		t.Fatal("used stale path after idle")
	}
	path.abandon(1, true)
	if path.flight != 0 {
		t.Fatal("fallback leaked credit")
	}
}

func TestDownloadFullBudgetDoesNotBlockPeer(t *testing.T) {
	path := &downloadPath{window: initialWindow, flight: initialWindow}
	s := newDownloadSender(downloadPipe{id: 1}, path)
	s.activate()
	blocks := make(chan *downloadBlock, 1)
	block := &downloadBlock{n: 1, err: io.EOF}
	block.data[0] = 123
	blocks <- block
	calls := 0
	err := s.transfer(t.Context(), blocks, nil, func(id uint64, p []byte) error {
		calls++
		if id != uint64(calls) || calls == 1 && (len(p) != 1 || p[0] != 123) || calls == 2 && len(p) != 0 {
			t.Fatal("invalid TLS record")
		}
		return nil
	})
	if err != nil || calls != 2 || path.flight != initialWindow {
		t.Fatal("other stream lost credit", err)
	}
}

func TestDownloadRingGrowth(t *testing.T) {
	path := &downloadPath{expanded: true}
	var flights [wideTransfers + 1]downloadFlight
	for i := range flights {
		f := &flights[i]
		f.path = path
		// Deliberately straddle each modulo boundary.
		f.base = 10007
		f.next = f.base
		limit := expandedWindow
		if i == wideTransfers {
			limit = downloadWindow
		}
		for range limit {
			if !f.room() {
				t.Fatal("premature backpressure", i, f.next)
			}
			f.slot(f.next).repairs = int(f.next)
			f.next++
		}
		if f.room() {
			t.Fatal("window unbounded", i)
		}
		for n := f.base; n < f.next; n++ {
			if f.slot(n).repairs != int(n) {
				t.Fatal("slot lost", i, n)
			}
		}
	}
	if path.extensions.Load() != wideTransfers {
		t.Fatal("incorrect budget")
	}
	flights[0].releaseExtension()
	if !flights[wideTransfers].room() {
		t.Fatal("did not reuse released capacity")
	}
	for i := range flights {
		flights[i].releaseExtension()
	}
	if path.extensions.Load() != 0 {
		t.Fatal("leaked expansion")
	}
}

func TestDownloadRequiresWindowGrant(t *testing.T) {
	f := downloadFlight{path: &downloadPath{}, slots: make([]downloadSegment, downloadWindow), base: 1, next: downloadWindow + 1}
	if f.room() || f.expanded {
		t.Fatal("overran peer window")
	}
}

func TestDownloadInitialRateSample(t *testing.T) {
	for _, tc := range []struct {
		name  string
		span  time.Duration
		count int
		lossy bool
		want  int
	}{
		{"fast", time.Millisecond, 3, false, 64},
		{"moderate", 6 * time.Millisecond, 3, false, 25},
		{"slow", 25 * time.Millisecond, 3, false, 10},
		{"short", time.Millisecond, 2, false, 10},
		{"repair", time.Millisecond, 3, true, 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &downloadPath{expanded: true, window: initialWindow, base: 300 * time.Millisecond}
			p.lossy.Store(tc.lossy)
			var b ackBurst
			now := time.Now()
			for i := range tc.count {
				id := uint64(i + 1)
				slot := &downloadSegment{data: make([]byte, downloadPrefix+downloadPayload), sent: now}
				ack := downloadAck{seen: id, delivered: id, at: now.Add(p.base + time.Duration(i)*tc.span)}
				b.observe(p, ack, slot)
				b.observe(p, ack, slot)
			}
			if p.current() != tc.want {
				t.Fatal(p.current(), tc.want)
			}
		})
	}
}

func TestDownloadParityPacing(t *testing.T) {
	now := time.Now()
	p := downloadPath{expanded: true, base: 256 * time.Millisecond, window: 512, last: now}
	if d := p.chargeRow(now, 8); d != 0 {
		t.Fatal("idle sender blocked", d)
	}
	if d := p.chargeRow(now, 8); d != 2*time.Millisecond {
		t.Fatal("unbounded or unpaced repair", d)
	}
	_, wait := p.reserve(now)
	if want := 2 * (p.base / time.Duration(p.target()) * 8); wait < want || wait > want+16*time.Nanosecond || p.flight != 0 {
		t.Fatal("unaccounted parity", wait, want, p.flight)
	}
	if ch, delay := p.reserve(now.Add(wait)); ch != nil || delay != 0 || p.flight != 1 {
		t.Fatal("failed to resume")
	}
}

func TestDownloadExtendedDrain(t *testing.T) {
	p := &downloadPath{expanded: true, window: expandedWindow, flight: downloadWindow + 1}
	f := downloadFlight{path: p, base: 1, next: 1, outstanding: p.flight}
	for i := 0; i < p.flight; i++ {
		if !f.room() {
			t.Fatal("full", i)
		}
		f.next++
	}
	if err := f.acknowledge(downloadAck{delivered: downloadWindow}); err != nil || p.extensions.Load() != 1 {
		t.Fatal("early release", err)
	}
	if err := f.acknowledge(downloadAck{delivered: downloadWindow + 1}); err != nil || p.extensions.Load() != 0 || f.slots != nil || f.outstanding != 0 {
		t.Fatal("drain", err)
	}
	if !f.room() || len(f.slots) != 16 {
		t.Fatal("did not restart small")
	}
}
