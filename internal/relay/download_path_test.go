package relay

import (
	"io"
	"testing"
	"testing/synctest"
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
	if f.room() || f.extensions != 0 {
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
		{"fast", time.Millisecond, 3, false, 300},
		{"capped", 200 * time.Microsecond, 3, false, 512},
		{"compressed", time.Microsecond, 3, false, 128},
		{"moderate", 6 * time.Millisecond, 3, false, 50},
		{"slow", 25 * time.Millisecond, 3, false, 12},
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

func TestDownloadUnevenStartupReceipts(t *testing.T) {
	// Two unequal receipt intervals do not establish a persistent rate.
	// The duplicated prefix still delivered four packet intervals in 6 ms.
	now := time.Now()
	for _, tc := range []struct {
		first   uint64
		history bool
		want    int
	}{
		{1, true, 100},
		{5, true, 50},
		{1, false, 50},
	} {
		p := downloadPath{expanded: true, history: tc.history, window: initialWindow, base: 300 * time.Millisecond}
		var b ackBurst
		slot := downloadSegment{sent: now, data: make([]byte, downloadPayload+downloadPrefix)}
		for i, ms := range []int{0, 2, 6} {
			id := tc.first + uint64(i)
			b.observe(&p, downloadAck{seen: id, delivered: id, at: now.Add(p.base + time.Duration(ms)*time.Millisecond)}, &slot)
		}
		if p.window != tc.want || p.spacing != 0 {
			t.Fatal(tc, p.window, p.spacing)
		}
	}
}

func TestDownloadLatePacer(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		history bool
		late    time.Duration
		want    int
	}{
		{true, 0, 1},
		{true, time.Millisecond, 13},
		{true, time.Second, 16},
		{false, time.Second, 8},
	} {
		// A recent train keeps a separate rate probe out of this burst.
		p := downloadPath{expanded: true, history: tc.history, window: expandedWindow, base: 150 * time.Millisecond,
			spacing: 80 * time.Microsecond, train: now, last: now, next: now.Add(-tc.late)}
		for range tc.want {
			if ch, wait := p.reserve(now); ch != nil || wait != 0 {
				t.Fatal("missed elapsed slot", tc, wait)
			}
		}
		if ch, wait := p.reserve(now); ch != nil || wait <= 0 || wait > p.spacing {
			t.Fatal("unbounded burst or excessive delay", tc, wait)
		}
	}
}

func TestDownloadReorderingGrace(t *testing.T) {
	const rtt = 160 * time.Millisecond
	for _, tc := range []struct {
		name    string
		n, seen uint64
		span    time.Duration
		repair  bool
	}{
		{"near", 40, 4, time.Millisecond, false},
		{"separated", 40, 4, 5 * time.Millisecond, true},
		{"many", 64, 33, time.Millisecond, true},
		{"tail", 4, 4, time.Millisecond, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := downloadPath{expanded: true, history: true, flight: int(tc.n), window: 128, base: rtt}
			f := downloadFlight{base: 1, next: tc.n + 1, outstanding: int(tc.n), path: &p, srtt: rtt, slots: make([]downloadSegment, tc.n)}
			now := time.Now()
			for id := f.base; id < f.next; id++ {
				f.slot(id).sent = now
			}
			f.slot(1).sent = now.Add(-tc.span)
			f.acknowledge(downloadAck{seen: tc.seen, history: (1 << (tc.seen - 1)) - 1, at: now.Add(rtt)})
			if f.slot(1).queued != tc.repair {
				t.Fatal("unexpected repair", f.slot(1).queued)
			}
			if !tc.repair {
				f.acknowledge(downloadAck{seen: tc.seen, delivered: tc.seen, history: 15, at: now.Add(rtt + time.Millisecond)})
				if f.base != tc.seen+1 || f.nextRepair() != nil || p.flight != int(tc.n-tc.seen) {
					t.Fatal("late delivery did not close gap")
				}
			}
		})
	}
}

func TestDownloadParityPacing(t *testing.T) {
	now := time.Now()
	p := downloadPath{expanded: true, base: 256 * time.Millisecond, window: 512, last: now}
	if d, ok := p.chargeRow(now, 8); !ok || d != 0 {
		t.Fatal("idle sender blocked", d)
	}
	if d, ok := p.chargeRow(now, 8); !ok || d != 2*time.Millisecond {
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
	f.acknowledge(downloadAck{delivered: downloadWindow})
	if p.extensions.Load() != 1 {
		t.Fatal("early release")
	}
	f.acknowledge(downloadAck{delivered: downloadWindow + 1})
	if p.extensions.Load() != 0 || f.slots != nil || f.outstanding != 0 {
		t.Fatal("drain")
	}
	if !f.room() || len(f.slots) != 16 {
		t.Fatal("did not restart small")
	}
}

func TestDownloadRecoveryFeedback(t *testing.T) {
	now := time.Now()
	p := &downloadPath{expanded: true, base: 300 * time.Millisecond, window: 512}
	var d deliveryTrack
	d.observe(p, downloadAck{seen: 3, at: now}, now.Add(-p.base), 14)
	sent := now.Add(-p.base)
	burst := d
	burst.observe(p, downloadAck{seen: 35, history: 0xff, at: now.Add(25 * time.Millisecond)}, sent, 112)
	if burst.recoverTo != 0 || p.window != 512 || p.spacing != 0 {
		t.Fatal("one contiguous gap must not trigger rate backoff")
	}
	recent := deliveryTrack{last: 64, start: now}
	recent.observe(p, downloadAck{seen: 80, history: 0xffffffffffff5555, at: now.Add(25 * time.Millisecond)}, sent, 112)
	if recent.recoverTo != 0 || p.spacing != 0 {
		t.Fatal("brief cluster outweighed full receipt history")
	}
	congested := downloadAck{seen: 35, history: 0x11111111, at: now.Add(25 * time.Millisecond)}
	d.observe(p, congested, sent, 112)
	if d.recoverTo != 112 || p.window >= 512 || p.spacing <= time.Millisecond {
		t.Fatal("no backoff", p.window, p.spacing)
	}
	prior := p.spacing
	// Feedback about old packets cannot cut the new budget again.
	d.observe(p, downloadAck{seen: 67, history: 0x01010101, at: now.Add(55 * time.Millisecond)}, sent, 201)
	if d.recoverTo != 112 || p.spacing != prior {
		t.Fatal("repeated backoff")
	}
	// A growing queue without any loss is not a rate collapse.
	d.observe(p, downloadAck{seen: 99, history: 0xffffffff, at: now.Add(time.Second)}, now.Add(time.Second-p.base), 234)
	d.observe(p, downloadAck{seen: 131, history: 0xffffffff, at: now.Add(1100 * time.Millisecond)}, now.Add(time.Second-p.base), 240)
	if d.recoverTo != 112 || p.spacing != prior {
		t.Fatal("false backoff")
	}
}

func TestDownloadLateReceiptsInRateSample(t *testing.T) {
	// Half the first 24 records appear to be missing. A second
	// bitmap may close those holes without advancing the high mark.
	for _, filled := range []bool{false, true} {
		now := time.Now()
		p := downloadPath{expanded: true, history: true, window: 512, flight: 40, base: 75 * time.Millisecond}
		f := downloadFlight{path: &p, base: 1, next: 41, outstanding: 40, slots: make([]downloadSegment, 40)}
		f.track.start = now
		for id := f.base; id < f.next; id++ {
			f.slot(id).sent = now.Add(-p.base - 20*time.Millisecond)
		}
		a := downloadAck{seen: 24, history: 0x555555, at: now.Add(6 * time.Millisecond)}
		f.acknowledge(a)
		if filled {
			a.history = 0xffffff
		}
		for range 3 {
			f.acknowledge(a)
		}
		f.acknowledge(downloadAck{seen: 40, history: a.history<<16 | 0x5555, at: now.Add(15 * time.Millisecond)})
		// 32 of 40 delivered is above the emergency backoff threshold.
		// Replaying the sparse bitmap must still trigger a real cut.
		if (f.track.recoverTo == 0) != filled || (p.spacing == 0) != filled || f.track.originals != 0 {
			t.Fatal(filled, f.track.recoverTo, p.spacing, f.track.originals)
		}
	}
}

func TestDownloadRepairOrder(t *testing.T) {
	p := &downloadPath{expanded: true, window: initialWindow, flight: initialWindow, base: 300 * time.Millisecond, spacing: time.Millisecond}
	f := downloadFlight{path: p, base: 11, next: 21, outstanding: 10, slots: make([]downloadSegment, 16)}
	f.queueRepair(17)
	f.queueRepair(12)
	f.queueRepair(15)
	if f.nextRepair() != f.slot(12) {
		t.Fatal("repair skipped oldest gap")
	}
	f.received(12, 0)
	if f.nextRepair() != f.slot(15) {
		t.Fatal("late ACK failed to cancel repair")
	}
	now := time.Now()
	p.next = now.Add(time.Millisecond)
	if delay := p.paceRepair(now); delay != time.Millisecond || p.flight != 9 {
		t.Fatal("unpaced or double charged repair", delay, p.flight)
	}
	f.received(15, 0)
	f.received(17, 0)
	if f.nextRepair() != nil {
		t.Fatal("retained stale repair")
	}
}

func TestDownloadParitySmallWindow(t *testing.T) {
	p := downloadPath{expanded: true, base: 300 * time.Millisecond, window: 40, spacing: 5 * time.Millisecond}
	now := time.Now()
	if _, ok := p.chargeRow(now, 8); !ok {
		t.Fatal("first row blocked")
	}
	before := p.next
	if _, ok := p.chargeRow(now, 8); ok || p.next != before {
		t.Fatal("queued excess parity")
	}
	p.flight = 1
	p.delivered(0, true)
	for i := 1; i <= 128; i++ {
		p.flight = 1
		p.delivered(300*time.Millisecond, false)
		if p.lossy.Load() != (i < 128) {
			t.Fatal("unexpected parity state after", i)
		}
	}
}

// An acknowledged suffix behind a hole still occupies history. It must
// not consume a second network window or escape the session memory cap.
func TestDownloadHistoryBudget(t *testing.T) {
	p := &downloadPath{expanded: true, history: true, window: expandedWindow, base: 300 * time.Millisecond}
	var fs [3]downloadFlight
	for i := range fs {
		f := &fs[i]
		f.path = p
		f.base = 1001
		f.next = f.base
		limit := historyWindow
		if i == 2 {
			limit = downloadWindow
		}
		for range limit {
			if !f.room() {
				t.Fatal("unexpected history stall", i, f.next)
			}
			*f.slot(f.next) = downloadSegment{received: f.next != f.base, data: []byte{byte(f.next)}}
			f.next++
		}
		if f.room() {
			t.Fatal("unbounded history", i)
		}
		for id := f.base; id < f.next; id++ {
			if f.slot(id).received != (id != f.base) || f.slot(id).data[0] != byte(id) {
				t.Fatal("record changed on growth", id)
			}
		}
	}
	if p.credit() != expandedWindow || p.extensions.Load() != wideTransfers {
		t.Fatal("incorrect credit", p.credit(), p.extensions.Load())
	}
	fs[0].releaseExtension()
	if !fs[2].room() || p.extensions.Load() != wideTransfers-1 {
		t.Fatal("unreleased history")
	}
	for i := range fs {
		fs[i].releaseExtension()
	}
	if p.extensions.Load() != 0 {
		t.Fatal("leaked history")
	}
}

func TestDownloadIsolatedGap(t *testing.T) {
	f := downloadFlight{path: &downloadPath{history: true}, base: 844, next: 857, confirmed: 855, repaired: 25, outstanding: 1, slots: make([]downloadSegment, 16)}
	f.slot(f.base).repairs = 3
	if !f.isolatedGap() {
		t.Fatal("single exhausted gap retired a working path")
	}
	f.outstanding = 2
	if f.isolatedGap() {
		t.Fatal("multiple pending records")
	}
	f.outstanding = 1
	f.next = f.base + 1
	if f.isolatedGap() {
		t.Fatal("no later receipts")
	}
}

func TestDownloadStartupTrain(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ids     []uint64
		spacing time.Duration
	}{
		{"duplicates", []uint64{2, 3, 4}, time.Millisecond},
		{"single", []uint64{5, 6, 7}, 2 * time.Millisecond},
		{"boundary", []uint64{3, 4, 5, 6}, 0},
		{"gap", []uint64{5, 7, 8}, 0},
		{"repeat", []uint64{5, 6, 6}, 0},
		{"reordered", []uint64{5, 7, 6, 8}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &downloadPath{expanded: true, history: true, base: 75 * time.Millisecond, window: initialWindow}
			var burst ackBurst
			slot := &downloadSegment{data: make([]byte, downloadPrefix+downloadPayload), sent: time.Now()}
			for i, id := range tc.ids {
				ack := downloadAck{seen: id, delivered: id, at: slot.sent.Add(p.base + time.Duration(i)*2*time.Millisecond)}
				burst.observe(p, ack, slot)
			}
			if p.spacing != tc.spacing || p.sampled != (tc.spacing != 0) {
				t.Fatal(p.spacing, p.sampled)
			}
		})
	}
}

func TestDownloadNarrowTrain(t *testing.T) {
	const rtt, spacing = 75 * time.Millisecond, 5 * time.Millisecond
	now := time.Now()
	p := downloadPath{expanded: true, history: true, window: 18, flight: 12,
		base: rtt, best: rtt, previous: rtt, spacing: spacing, last: now}
	// The 16 ms allowance advances three packets alongside the one due.
	for range 4 {
		if ch, delay := p.reserve(now); ch != nil || delay != 0 {
			t.Fatal("blocked within train", delay)
		}
	}
	if ch, delay := p.reserve(now); ch != nil || delay != 4*spacing || p.flight != 16 {
		t.Fatal("unaccounted burst", delay, p.flight)
	}
	p.flight = 12
	later := now.Add(2 * rtt)
	p.previous = rtt + 15*time.Millisecond
	if p.trainSize(later, spacing) != 0 {
		t.Fatal("probed through queueing")
	}
	p.previous = rtt
	p.lossy.Store(true)
	if p.trainSize(later, spacing) != 0 {
		t.Fatal("probed through loss")
	}
	p.lossy.Store(false)
	p.history = false
	if p.trainSize(later, spacing) != 0 {
		t.Fatal("legacy path changed")
	}
}

func TestDownloadSingleBatchSample(t *testing.T) {
	const rtt = 100 * time.Millisecond
	now := time.Now()
	p := downloadPath{history: true, expanded: true, base: rtt, spacing: 5 * time.Millisecond, train: now}
	f := downloadFlight{base: 15, next: 19, path: &p, slots: make([]downloadSegment, 16)}
	for id := f.base; id < f.next; id++ {
		*f.slot(id) = downloadSegment{sent: now, data: make([]byte, downloadPrefix+downloadPayload)}
	}
	a := downloadAck{seen: 18, delivered: 18, history: 15, at: now.Add(rtt + 6*time.Millisecond)}
	if step := f.batchSpacing(a, now, rtt); step != 2*time.Millisecond {
		t.Fatal("ignored ACK delay", step)
	}
	// A short, repaired or previously reported record cannot establish
	// that three full packets crossed the bottleneck together.
	original := *f.slot(17)
	for _, invalid := range []downloadSegment{
		{sent: now, data: original.data[:100]},
		{sent: now, data: original.data, repairs: 1},
		{sent: now, data: original.data, received: true},
		{sent: now.Add(-5 * time.Millisecond), data: original.data},
	} {
		*f.slot(17) = invalid
		if step := f.batchSpacing(a, now, rtt); step != 0 {
			t.Fatal("invalid rate observation", step)
		}
	}
	*f.slot(17) = original
	a.delivered = 14
	if step := f.batchSpacing(a, now, rtt); step != 0 {
		t.Fatal("counted out-of-order delivery")
	}
}

func TestDownloadBodyGapBudget(t *testing.T) {
	// Put the gap across the end of the ring. None of the outstanding
	// slots may be treated as received by a partial repair.
	f := downloadFlight{path: &downloadPath{history: true}, base: 127, next: 127 + 3 + groupWidth, outstanding: 3, slots: make([]downloadSegment, 64)}
	f.slot(f.base).repairs = 3
	for id := f.base + 3; id < f.next; id++ {
		f.slot(id).received = true
	}
	if f.bodyGap(3) != 3 || f.bodyGap(2) != 0 || f.bodyGap(0) != 0 {
		t.Fatal("incorrect remaining repair budget")
	}
	f.next--
	if f.bodyGap(ackBatch) != 0 {
		t.Fatal("bridged without enough later receipts")
	}
	f.next++
	f.path.history = false
	if f.bodyGap(ackBatch) != 0 {
		t.Fatal("bridged without extended history")
	}
	f.path.history = true
	f.slot(f.base).repairs--
	if f.bodyGap(ackBatch) != 0 {
		t.Fatal("skipped remaining datagram repair")
	}
}

func TestSharedOpeningRetry(t *testing.T) {
	now := time.Now()
	p := downloadPath{history: true, expanded: true, base: 80 * time.Millisecond, window: initialWindow, flight: 3}
	if p.reserveOpeningRetry(now, 0, 1) || p.reserveOpeningRetry(now, 2, 2) || p.reserveOpeningRetry(now, 2, 1) {
		t.Fatal("unreserved or batch copy slipped past competing senders")
	}
	if !p.reserveOpeningRetry(now, 1, 1) || !p.next.After(now) || p.flight != 3 {
		t.Fatal("missing charge for the one outstanding repair")
	}
	if p.reserveOpeningRetry(now, 1, 1) {
		t.Fatal("two streams used the same pacing interval")
	}
	p.flight = initialWindow + 1
	if p.reserveOpeningRetry(p.next, 1, 1) {
		t.Fatal("repaired above the reduced window")
	}
	p.flight = 3
	p.history = false
	if p.reserveOpeningRetry(p.next, 1, 1) {
		t.Fatal("changed legacy feedback behavior")
	}
}

func TestRecoveryRequiresContiguousProgress(t *testing.T) {
	now := time.Now()
	r := recoveryRate{start: now, ordered: 50000}
	if r.faster(now.Add(maxYield/2), 24000) {
		t.Fatal("sampled a partial interval")
	}
	if !r.faster(now.Add(maxYield), 24000) {
		t.Fatal("ignored faster delivery")
	}
	if r.faster(now.Add(2*maxYield), 24000) {
		t.Fatal("stale delivery hid a stall")
	}
	if r.faster(now.Add(3*maxYield), 36500) {
		t.Fatal("equal delivery was treated as faster")
	}
}

// A delayed batch can contain both original receipts and repair receipts.
// It does not describe two independent rounds of congestion.
func TestDownloadRepairWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const rtt = 75 * time.Millisecond
		p := downloadPath{history: true, expanded: true, base: rtt, window: 100}
		round := func(elapsed time.Duration, want int) {
			t.Helper()
			n := p.window
			p.flight = n
			for i := range n {
				p.delivered(elapsed, i%3 == 0)
			}
			if p.window != want || p.flight != 0 || p.round != 0 || p.repairs != 0 {
				t.Fatalf("window %d want %d flight %d round %d repairs %d", p.window, want, p.flight, p.round, p.repairs)
			}
		}
		round(rtt, 70)
		time.Sleep(rtt)
		round(rtt, 70)
		time.Sleep(rtt)
		round(rtt, 49)
		round(2*rtt, 34)
		round(0, 23)
		p.history = false
		round(rtt, 16)
	})
}

// A narrow flight can run out of source data or credit before it has
// 32 later receipts. Model the two observed flights, including records
// that are still in transit beyond the gap.
func TestBodyGapWithLimitedFeedback(t *testing.T) {
	for _, tc := range []struct {
		base, next          uint64
		pending             int
		confirmed, repaired uint64
	}{
		{115, 139, 11, 98, 24}, {818, 855, 10, 589, 139},
	} {
		f := downloadFlight{
			path: &downloadPath{history: true}, slots: make([]downloadSegment, 64),
			base: tc.base, next: tc.next, outstanding: tc.pending,
			confirmed: tc.confirmed, repaired: tc.repaired, srtt: 80 * time.Millisecond,
		}
		f.slot(f.base).repairs = 3
		for id := f.base + 1; id <= f.next-uint64(f.outstanding); id++ {
			f.slot(id).received = true
		}
		if f.bodyGap(ackBatch) != 1 {
			t.Fatalf("base %d did not isolate a single exhausted record", tc.base)
		}
		f.srtt = 0
		if f.bodyGap(ackBatch) != 0 {
			t.Fatal("unmeasured path")
		}
		f.srtt = 80 * time.Millisecond
		f.confirmed, f.repaired = groupWidth-1, 0
		if f.bodyGap(ackBatch) != 0 {
			t.Fatal("insufficient history")
		}
		f.confirmed, f.repaired = groupWidth, groupWidth/4
		if f.bodyGap(ackBatch) != 0 {
			t.Fatal("heavy repairs")
		}
		f.repaired = 0
		f.outstanding = 1
		f.next = f.base + ackBatch
		if f.bodyGap(ackBatch) != 0 {
			t.Fatal("less than one batch of receipts")
		}
		f.next++
		if f.bodyGap(ackBatch) != 1 {
			t.Fatal("one complete batch")
		}
		f.outstanding = tc.pending
		f.next = f.base + uint64(2*f.outstanding-1)
		if f.bodyGap(ackBatch) != 0 {
			t.Fatal("more missing than confirmed")
		}
	}
}

// A mild delay increase also occurs when the sender fills a queue.
// Retain the congestion response without evidence of a settled path.
func TestDownloadDelayLimit(t *testing.T) {
	const base = 75 * time.Millisecond
	for _, tc := range []struct {
		name              string
		spacing, previous time.Duration
		repairs           int
	}{
		{"first-round", time.Millisecond, base, 0},
		{"still-rising", time.Millisecond, 97 * time.Millisecond, 0},
		{"draining", time.Millisecond, 106 * time.Millisecond, 0},
		{"unknown-rate", 0, 100 * time.Millisecond, 0},
		{"full-pipe", 2 * time.Millisecond, 100 * time.Millisecond, 0},
		{"loss", time.Millisecond, 100 * time.Millisecond, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := downloadPath{expanded: true, history: true, base: base, window: 40, flight: 40,
				spacing: tc.spacing, previous: tc.previous}
			for i := range 40 {
				p.delivered(100*time.Millisecond, i < tc.repairs)
			}
			if p.base != base || p.window != 36 || p.shifted {
				t.Fatal("expected delay backoff", p.base, p.window, p.shifted)
			}
		})
	}
}
