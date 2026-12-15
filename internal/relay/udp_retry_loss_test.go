package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mergemat/continuity/internal/ports"
)

func retryLossPackets() [][]byte {
	in := make([][]byte, 12000)
	rng := rand.New(rand.NewPCG(1, 2))
	sizes := []int{64, 256, 900, 1200, 1200, 1350, 1350, 1350}
	for i := range in {
		payload := make([]byte, sizes[rng.IntN(len(sizes))])
		binary.BigEndian.PutUint32(payload, uint32(i))
		for j := 4; j < len(payload); j++ {
			payload[j] = byte(i + j)
		}
		in[i] = append(udpHeader(nil, testTarget), payload...)
	}
	return in
}

// UDP_RETRY_LOSS=1 go test -run '^TestUDPRetryLoss$' -count=1 -v ./internal/relay
// Same payloads and original frame losses as TestUDPRepairLoss, with 200 ms
// one way instead of 20 ms. Also replay the same trace with a 900 ms pause
// every 60 packets, keeping both peers warm. No QUIC overhead, congestion,
// pacing or application retransmissions. Count all frames, even lost ones.
func TestUDPRetryLoss(t *testing.T) {
	if os.Getenv("UDP_RETRY_LOSS") != "1" {
		t.Skip("set UDP_RETRY_LOSS=1 for seeded retry comparison")
	}
	in := retryLossPackets()
	for _, trace := range retryLossTraces() {
		var baseline lossBaseline
		for _, pause := range []int{0, 900} {
			name := "steady"
			if pause > 0 {
				name = "bursts60"
			}
			t.Run(trace.name+"/"+name, func(t *testing.T) {
				for _, mode := range []string{"plain", "interleaved", "retry"} {
					synctest.Test(t, func(t *testing.T) {
						trace.compareRetry(t, in, mode, pause, 5, 200, &baseline)
					})
				}
			})
		}
	}
}

type retryLossWire struct {
	lossWire
	mu           sync.Mutex
	queue        map[int][]lossEvent
	aux          *rand.Rand
	frames, size int
}

func (w *retryLossWire) SendDatagram(p []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lossWire.SendDatagram(p)
}

func (w *retryLossWire) sent() [][]byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	packets := w.packets
	w.packets = nil
	return packets
}

func (w *retryLossWire) submit(ms int, p []byte, lost bool) {
	w.frames++
	w.size += len(p)
	if !lost {
		w.queue[ms] = append(w.queue[ms], lossEvent{ms, p})
	}
}

// The reverse requests and forward repeats/tail markers have independent
// RNGs and 5% loss per frame, plus the same extra 1% loss on split halves.
func (w *retryLossWire) feedback(ms, jitter, oneWay int) {
	for _, f := range w.sent() {
		lost := w.aux.IntN(20) == 0
		if (f[0] == 1 || f[0] == 2) && w.aux.IntN(100) == 0 {
			lost = true
		}
		w.submit(ms+oneWay+w.aux.IntN(jitter+1), f, lost)
	}
}

func (trace lossTrace) compareRetry(t *testing.T, in [][]byte, mode string, pause, spacing, oneWay int, baseline *lossBaseline) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	start := time.Now()
	wire := func(seed uint64) *retryLossWire {
		return &retryLossWire{
			lossWire: lossWire{small: trace.small, start: start},
			queue:    make(map[int][]lossEvent), aux: rand.New(rand.NewPCG(seed, 1)),
		}
	}
	fwd, back := wire(43), wire(44)
	s := packetSender{stream: fwd}
	var rx, tx assembler
	switch mode {
	case "interleaved":
		s.repair, rx.repair = new(repairEncoder), new(repairDecoder)
	case "retry":
		tx.retry, rx.retry = newRetryPeer(), newRetryPeer()
		s.retry = tx.retry
		go tx.retry.run(ctx, &s)
		go rx.retry.run(ctx, &packetSender{stream: back, retry: rx.retry})
	}

	at := func(i int) int { return spacing*i + pause*(i/60) }
	seen, dropped := make([]bool, len(in)), make([]bool, len(in))
	var delays, restored []int
	duplicates := 0
	deliver := func(addr netip.AddrPort, p, payload []byte) {
		if len(payload) < 4 {
			t.Fatal("short payload")
		}
		i := int(binary.BigEndian.Uint32(payload))
		if i >= len(in) || addr != testTarget || !bytes.Equal(p, in[i]) {
			t.Fatal("corrupt packet", i)
		}
		if seen[i] {
			duplicates++
			return
		}
		seen[i] = true
		ms := int(time.Since(start).Milliseconds()) - at(i)
		delays = append(delays, ms)
		if dropped[i] {
			restored = append(restored, ms)
		}
	}

	// Drain timers before new sends at the same millisecond. Wait for
	// both real peer workers before inspecting their captured frames.
	drain := func(ms int) {
		synctest.Wait()
		fwd.feedback(ms, trace.jitter, oneWay)
		back.feedback(ms, trace.jitter, oneWay)
	}
	i, left := 0, 0
	for ms := 0; ms <= at(len(in)-1)+2000; ms++ {
		send := i < len(in) && at(i) == ms
		if s.retry == nil && !send && len(fwd.queue[ms]) == 0 {
			continue
		}
		time.Sleep(time.Duration(ms)*time.Millisecond - time.Since(start))
		if s.retry != nil {
			drain(ms)
		}
		if send {
			if err := s.send(in[i]); err != nil {
				t.Fatal(err)
			}
			// Keep the original and parity draws in lossTrace.simulate order.
			r := rand.New(rand.NewPCG(42, uint64(i)))
			if left == 0 && r.IntN(20*trace.burst) == 0 {
				left = trace.burst
			}
			frames := fwd.sent()
			if len(frames) == 0 {
				t.Fatal("original not sent")
			}
			parts := 1
			if frames[0][0] == 1 {
				parts = 2
			}
			for j, f := range frames {
				lost := left > 0
				if trace.burst == 1 && j >= parts {
					lost = r.IntN(20) == 0
				}
				if trace.small && (f[0] == 1 || f[0] == 2) && r.IntN(100) == 0 {
					lost = true
				}
				if j < parts && lost {
					dropped[i] = true
				}
				fwd.submit(ms+oneWay+r.IntN(trace.jitter+1), f, lost)
			}
			left = max(0, left-1)
			i++
		}
		if len(fwd.queue[ms])+len(back.queue[ms]) == 0 {
			continue
		}
		if fwd.arrivals = fwd.queue[ms]; len(fwd.arrivals) > 0 {
			delete(fwd.queue, ms)
			rx.receivePackets(ctx, fwd, ports.Set{}, deliver)
		}
		if back.arrivals = back.queue[ms]; len(back.arrivals) > 0 {
			delete(back.queue, ms)
			tx.receivePackets(ctx, back, ports.Set{}, func(netip.AddrPort, []byte, []byte) { t.Fatal("control escaped") })
		}
		if s.retry != nil {
			drain(ms)
		}
	}

	total := fwd.size + back.size
	if baseline.dropped == nil {
		baseline.dropped, baseline.wireBytes = dropped, total
	} else if !slices.Equal(baseline.dropped, dropped) {
		t.Fatal("original loss masks differ")
	}
	lost := 0
	for i, drop := range dropped {
		if drop {
			lost++
		} else if !seen[i] {
			t.Fatal("missing intact packet", i)
		}
	}
	var asked, repeats uint64
	if s.retry != nil {
		asked, repeats = rx.retry.asked.Load(), tx.retry.repeats.Load()
		// Require recovery across the rate sweep, retaining the stricter original floor.
		if asked == 0 || 10*len(restored) < 7*lost || (spacing == 5 && oneWay == 200 && 4*len(restored) < 3*lost) {
			t.Fatalf("insufficient feedback or recovery: requested %d, restored %d/%d", asked, len(restored), lost)
		}
	}
	slices.Sort(delays)
	slices.Sort(restored)
	pct := func(d []int, p int) int {
		if len(d) == 0 {
			return 0
		}
		return d[(p*len(d)-1)/100]
	}
	t.Logf("%s first=%d missing=%d duplicates=%d restored=%d/%d p50_ms=%d p95_ms=%d restored_p50_ms=%d restored_p95_ms=%d asked=%d repeats=%d frames=%d feedback_bytes=%d bytes=%d (+%.2f%%)",
		mode, len(delays), len(in)-len(delays), duplicates, len(restored), lost,
		pct(delays, 50), pct(delays, 95), pct(restored, 50), pct(restored, 95), asked, repeats,
		fwd.frames+back.frames, back.size, total, 100*float64(total-baseline.wireBytes)/float64(baseline.wireBytes))
	if duplicates != 0 || len(fwd.queue)+len(back.queue) != 0 {
		t.Fatal("duplicate delivery or undrained events")
	}
}

func retryLossTraces() []lossTrace {
	return []lossTrace{
		{"random", 1, 0, false},
		{"burst2", 2, 0, false},
		{"burst3", 3, 0, false},
		{"burst2-jitter-fragments", 2, 35, true},
		{"burst3-jitter-fragments", 3, 35, true},
	}
}
