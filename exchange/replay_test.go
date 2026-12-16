package exchange

import (
	"bytes"
	"context"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestReplayGrowthPreservesUnalignedWindow(t *testing.T) {
	var pool ReplayBudget
	pool.SetLimit(1)
	data := make([]byte, 4*flowCredit+pageSize)
	for i := range data {
		data[i] = byte(i*17 + (i >> 15))
	}
	for _, offset := range []uint64{0, 1, pageSize - 1, flowCredit - 91} {
		now := time.Now()
		base := uint64(2*flowCredit) + offset
		f := &flowBuffer{pages: make([][]byte, flowCredit/pageSize), base: base, end: base,
			lastCredit: now.Add(-25 * time.Millisecond), previousGap: 25 * time.Millisecond, burst: true, creditLag: 100 * time.Millisecond}
		f.append(data[base : base+flowCredit])
		pos := base + ackStep + 3
		f.considerGrowth(&pool, pos, now)
		if len(f.pages) != expandedCredit/pageSize || pool.used.Load() != 1 {
			t.Fatal("not admitted")
		}
		f.base = pos
		// Fill the entire larger ring. Its first and last byte can land
		// in the same page, and that page must survive a cursor retry.
		more := make([]byte, expandedCredit-(f.end-pos))
		for i := range more {
			more[i] = byte(i*7 + (i >> 15))
		}
		want := append(bytes.Clone(data[pos:f.end]), more...)
		f.append(more)
		for _, delta := range []uint64{0, 1, pageSize - 1, flowCredit + 86, expandedCredit - 1} {
			got := make([]byte, len(want)-int(delta))
			if n := f.readAt(got, pos+delta); n != len(got) || !bytes.Equal(got, want[delta:]) {
				t.Fatalf("offset %d, retry %d: replay changed", offset, delta)
			}
		}
		// A pending Read can still add a full page. Keep the loan until
		// even that case fits, then retry the entire partially wrapped tail.
		s := &Session{flow: f, replay: &pool}
		s.releaseBulk()
		f.base = f.end - (flowCredit - pageSize) - 1
		s.shrinkReplay()
		if !f.draining || pool.used.Load() != 1 {
			t.Fatal("premature contraction")
		}
		f.base++
		s.shrinkReplay()
		if f.draining || pool.used.Load() != 0 || len(f.pages) != flowCredit/pageSize {
			t.Fatal("allowance retained")
		}
		tail := append(bytes.Clone(want[f.base-pos:]), data[:pageSize]...)
		f.append(data[:pageSize])
		got := make([]byte, len(tail))
		if n := f.readAt(got, f.base); n != flowCredit || !bytes.Equal(tail, got) {
			t.Fatalf("tail corrupted after shrink offset %d", offset)
		}
	}
}

func TestReplayCreditSpacing(t *testing.T) {
	for _, c := range []struct {
		before, after, confirmed uint64
		want                     bool
	}{
		{ackStep - 1, ackStep + 17, 0, true},
		{flowCredit - 1, flowCredit + 14, 0, true},
		{flowCredit + ackStep - 1, flowCredit + ackStep + 8, 0, false},
		{flowCredit + ackStep - 1, flowCredit + ackStep + 8, ackStep + 8, true},
		{flowCredit + 2*ackStep - 1, flowCredit + 2*ackStep + 17, 0, true},
		{flowCredit + 2*ackStep, flowCredit + 2*ackStep + 17, flowCredit, false},
	} {
		if creditDue(c.before, c.after, c.confirmed) != c.want {
			t.Fatalf("credit mismatch: %+v", c)
		}
	}
}

func TestReplayCreditAcrossSchedules(t *testing.T) {
	const expandedStep = 384 << 10
	// Check boundaries with a lagging receipt and with up-to-date
	// receipts. A partial frame may carry us across the switch.
	for _, tc := range []struct {
		offset           uint64
		lagging, current bool
	}{
		{expandedCredit, true, true},
		{expandedCredit + ackStep, false, true},
		{expandedCredit + expandedStep, true, false},
		{expandedCredit + 2*ackStep, false, true},
		{expandedCredit + 2*expandedStep, true, true},
	} {
		for _, skew := range []uint64{0, 1, pageSize - 1} {
			pos := tc.offset + skew
			before := pos - pageSize
			if creditDue(before, pos, 0) != tc.lagging || creditDue(before, pos, before) != tc.current {
				t.Fatalf("unexpected credit at %d", pos)
			}
		}
	}
	// Assume either schedule can be selected on every frame. Every
	// common boundary must advance even if the other credits are lost.
	for boundary := uint64(expandedCredit); boundary <= 8*flowCredit; boundary += 2 * expandedStep {
		for _, offset := range []uint64{0, 1, pageSize - 1} {
			pos := boundary + offset
			for _, confirmed := range []uint64{0, pos - flowCredit - 1, pos - flowCredit, pos - pageSize} {
				if !creditDue(pos-pageSize, pos, confirmed) {
					t.Fatalf("missed common credit at %d with %d confirmed", pos, confirmed)
				}
			}
		}
	}
}

func TestReplayLongPauseAfterSeveralWindows(t *testing.T) {
	for _, tc := range []struct {
		start uint64
		pause time.Duration
		want  bool
	}{
		{2 * flowCredit, 450 * time.Millisecond, false},
		{4 * flowCredit, 450 * time.Millisecond, true},
		{4 * flowCredit, 551 * time.Millisecond, false},
	} {
		var pool ReplayBudget
		pool.SetLimit(1)
		now := time.Now()
		f := flowBuffer{pages: make([][]byte, flowCredit/pageSize), base: tc.start, lastCredit: now}
		for _, gap := range []time.Duration{tc.pause, 25 * time.Millisecond, 25 * time.Millisecond} {
			f.end = f.base + flowCredit
			now = now.Add(gap)
			f.considerGrowth(&pool, f.base+ackStep, now)
			f.base += ackStep
		}
		if (pool.used.Load() != 0) != tc.want {
			t.Fatalf("start %d, pause %v: loan %d", tc.start, tc.pause, pool.used.Load())
		}
	}
}

func TestReplayRequiresSustainedBurst(t *testing.T) {
	for _, tc := range []struct {
		name                string
		prev, first, second int
		pos, room           uint64
		want                bool
	}{
		{"fast", 140, 22, 40, 2 * flowCredit, 0, true},
		{"startup", 140, 22, 40, 2*flowCredit - 1, 0, false},
		{"not-full", 140, 22, 40, 2 * flowCredit, 1, false},
		{"continuous", 35, 22, 40, 2 * flowCredit, 0, false},
		{"idle", 450, 22, 40, 2 * flowCredit, 0, false},
		{"only-one", 140, 80, 20, 2 * flowCredit, 0, false},
		{"delayed-second", 140, 20, 80, 2 * flowCredit, 0, false},
		{"both-slow", 140, 41, 41, 2 * flowCredit, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var pool ReplayBudget
			pool.SetLimit(1)
			now := time.Now()
			f := flowBuffer{pages: make([][]byte, flowCredit/pageSize), base: tc.pos - 2*ackStep, lastCredit: now, creditLag: 100 * time.Millisecond, previousGap: time.Duration(tc.prev) * time.Millisecond}
			for _, delay := range []int{tc.first, tc.second} {
				f.end = f.base + flowCredit - tc.room
				now = now.Add(time.Duration(delay) * time.Millisecond)
				f.considerGrowth(&pool, f.base+ackStep, now)
				f.base += ackStep
			}
			if (pool.used.Load() != 0) != tc.want {
				t.Fatalf("used=%d", pool.used.Load())
			}
		})
	}
}

func replaySession(t *testing.T, pool *ReplayBudget, peer byte) *Session {
	ctx, cancel := context.WithCancel(t.Context())
	s := &Session{ctx: ctx, cancel: cancel, peer: [32]byte{peer}, changed: make(chan struct{}), replay: pool, flow: &flowBuffer{pages: make([][]byte, flowCredit/pageSize)}}
	t.Cleanup(s.Close)
	return s
}

// Model a full initial window, a pause and two fast credits.
func replayBurst(s *Session) {
	f := s.flow
	f.base = flowCredit
	now := time.Now()
	for _, gap := range []int{0, 145, 25, 25} {
		now = now.Add(time.Duration(gap) * time.Millisecond)
		f.end = f.base + flowCredit
		s.replayCredit(f.base+ackStep, now, nil)
		f.base += ackStep
		s.shrinkReplay()
	}
}

func TestReplayBudgetBoundAndRelease(t *testing.T) {
	var p ReplayBudget
	if p.acquire() {
		t.Fatal("zero budget lent a window")
	}
	p.SetLimit(1024)
	var group sync.WaitGroup
	sessions := make([]*Session, 96)
	for i := range sessions {
		sessions[i] = replaySession(t, &p, byte(i))
		group.Go(func() { replayBurst(sessions[i]) })
	}
	group.Wait()
	if n := p.used.Load(); n != 8 {
		t.Fatalf("4 MiB cap: %d", n)
	}
	p.SetLimit(1)
	if p.acquire() || p.used.Load() != 8 {
		t.Fatal("lower limit revoked or leaked a loan")
	}
	for _, s := range sessions {
		group.Go(s.Close)
		group.Go(s.Close)
	}
	group.Wait()
	if p.used.Load() != 0 || len(p.active) != 0 {
		t.Fatal("close leaked a loan or active device")
	}
}

func TestReplayRetiresOnContentionOrSlowCredit(t *testing.T) {
	for _, mode := range []string{"contend", "slow", "eof"} {
		t.Run(mode, func(t *testing.T) {
			var p ReplayBudget
			p.SetLimit(4)
			a := replaySession(t, &p, 1)
			other := replaySession(t, &p, 2)
			replayBurst(a)
			replayBurst(other)
			if p.used.Load() != 2 {
				t.Fatal("different peers shared a restriction")
			}
			if mode == "contend" {
				b := replaySession(t, &p, 1)
				replayBurst(b)
				if p.used.Load() != 2 {
					t.Fatal("second bulk obtained an allowance")
				}
			}
			a.outEOF = mode == "eof"
			f := a.flow
			f.end = f.base + expandedCredit
			for i := 0; i < 3; i++ {
				pos := f.base + ackStep
				a.replayCredit(pos, f.lastCredit.Add(150*time.Millisecond), nil)
				f.base = pos
				a.shrinkReplay()
				if i == 0 && (mode == "slow") == f.draining {
					t.Fatal("incorrect retirement on first gap")
				}
				if i < 2 && p.used.Load() != 2 {
					t.Fatal("unsafe shrink")
				}
			}
			if f.draining || p.used.Load() != 1 || len(f.pages) != flowCredit/pageSize || len(other.flow.pages) != expandedCredit/pageSize {
				t.Fatal("wrong session retired")
			}
		})
	}
}

func TestReplayReturnsOnQuietResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var p ReplayBudget
		p.SetLimit(1)
		s := replaySession(t, &p, 1)
		replayBurst(s)
		f := s.flow
		f.base = 0
		f.end = 0
		f.lastCredit = time.Now()
		if p.used.Load() != 1 {
			t.Fatal("missing allowance")
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.serveFlow(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), "flow/0", false)
		}()
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if p.used.Load() != 0 || len(p.active) != 0 {
			t.Fatal("live idle session retained allowance")
		}
		next := replaySession(t, &p, 1)
		replayBurst(next)
		if p.used.Load() != 1 {
			t.Fatal("returned allowance unavailable")
		}
		s.Close()
		<-done
		if p.used.Load() != 1 {
			t.Fatal("idle session released another session's allowance")
		}
	})
}

func BenchmarkReplayCredit(b *testing.B) {
	var p ReplayBudget
	p.SetLimit(8)
	f := &flowBuffer{pages: make([][]byte, flowCredit/pageSize)}
	s := &Session{ctx: b.Context(), replay: &p, flow: f}
	now := time.Now()
	b.ReportAllocs()
	for b.Loop() {
		f.end = f.base + flowCredit
		now = now.Add(45 * time.Millisecond)
		s.replayCredit(f.base+ackStep, now, nil)
		f.base += ackStep
		s.shrinkReplay()
	}
	s.releaseBulk()
}

func BenchmarkReplayRemap(b *testing.B) {
	f := flowBuffer{pages: make([][]byte, flowCredit/pageSize)}
	f.append(make([]byte, flowCredit))
	f.base = ackStep + 1
	b.ReportAllocs()
	for b.Loop() {
		f.resize(f.base, expandedCredit/pageSize)
		f.resize(f.base, flowCredit/pageSize)
	}
}

// A fast path can briefly bunch credits after a single outlier. Continue
// with a genuine full-window pause to verify that growth is still possible.
func TestReplayRejectsTransientJitter(t *testing.T) {
	var p ReplayBudget
	p.SetLimit(1)
	f := flowBuffer{pages: make([][]byte, flowCredit/pageSize)}
	now := time.Now()
	advance := func(gaps ...int) {
		for _, ms := range gaps {
			f.end = f.base + flowCredit
			now = now.Add(time.Duration(ms) * time.Millisecond)
			f.considerGrowth(&p, f.base+ackStep, now)
			f.base += ackStep
		}
	}
	advance(0, 36, 28, 31, 42, 87, 33, 35)
	if p.used.Load() != 0 {
		t.Fatal("one jittered burst inflated an already fast path")
	}
	advance(180, 25, 25)
	if p.used.Load() != 1 {
		t.Fatal("sustained full window could not grow")
	}
}
