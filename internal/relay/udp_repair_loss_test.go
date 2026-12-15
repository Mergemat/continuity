package relay

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mergemat/continuity/internal/ports"
)

type lossEvent struct {
	ms int
	p  []byte
}

type lossTrace struct {
	name          string
	burst, jitter int
	small         bool
}

type lossBaseline struct {
	wireBytes int
	dropped   []bool
}

type lossWire struct {
	limitedPath
	small    bool
	arrivals []lossEvent
	start    time.Time
}

func (w *lossWire) SendDatagram(p []byte) error {
	if w.small {
		return w.limitedPath.SendDatagram(p)
	}
	w.packets = append(w.packets, bytes.Clone(p))
	return nil
}

func (w *lossWire) ReceiveDatagram(context.Context) ([]byte, error) {
	if len(w.arrivals) == 0 {
		return nil, io.EOF
	}
	e := w.arrivals[0]
	w.arrivals = w.arrivals[1:]
	time.Sleep(time.Duration(e.ms)*time.Millisecond - time.Since(w.start))
	return e.p, nil
}

// UDP_REPAIR_LOSS=1 go test -run '^TestUDPRepairLoss$' -count=1 -v ./internal/relay
// Simulate one minute at 200 replies/s. Count all submitted frame bytes
// (including lost fragments and parity, excluding QUIC). Replay on a virtual
// clock to exercise actual encoder and decoder deadlines without real sleeps.
func TestUDPRepairLoss(t *testing.T) {
	if os.Getenv("UDP_REPAIR_LOSS") != "1" {
		t.Skip("set UDP_REPAIR_LOSS=1 for seeded loss simulation")
	}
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
	for _, trace := range []lossTrace{
		{"random", 1, 0, false},
		{"burst2", 2, 0, false},
		{"burst3", 3, 0, false},
		{"burst2-jitter-fragments", 2, 35, true},
		{"burst3-jitter-fragments", 3, 35, true},
	} {
		t.Run(trace.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var baseline lossBaseline
				for _, mode := range []string{"plain", "xor6", "interleaved"} {
					trace.simulate(t, in, mode, &baseline)
				}
			})
		})
	}
}

func (trace lossTrace) simulate(t *testing.T, in [][]byte, mode string, baseline *lossBaseline) {
	const spacing = 5
	count := len(in)
	w := &lossWire{small: trace.small}
	s := packetSender{stream: w}
	var a assembler
	if mode != "plain" {
		s.repair = new(repairEncoder)
		a.repair = new(repairDecoder)
	}
	dropped := make([]bool, count)
	left, total, frames := 0, 0, 0
	for i, p := range in {
		if mode == "xor6" && s.repair.count == 0 {
			s.repair.depth = 1 // sequential reference encoder
		}
		if err := s.send(p); err != nil {
			t.Fatal(err)
		}
		// Seed by original index. Independent 5% random losses, or
		// ~5% outages covering all frames in 2 or 3 adjacent slots.
		r := rand.New(rand.NewPCG(42, uint64(i)))
		if left == 0 && r.IntN(20*trace.burst) == 0 {
			left = trace.burst
		}
		// The original precedes any parity, even when split.
		parts := 1
		if w.packets[0][0] == 1 {
			parts = 2
		}
		for j, f := range w.packets {
			total += len(f)
			frames++
			lost := left > 0
			if trace.burst == 1 && j >= parts {
				lost = r.IntN(20) == 0
			}
			// Small paths also independently drop 1% of halves.
			if trace.small && (f[0] == 1 || f[0] == 2) && r.IntN(100) == 0 {
				lost = true
			}
			ms := spacing*i + 20 + r.IntN(trace.jitter+1)
			if lost {
				if j < parts {
					dropped[i] = true
				}
				continue
			}
			w.arrivals = append(w.arrivals, lossEvent{ms, f})
		}
		left = max(0, left-1)
		w.packets = w.packets[:0]
		time.Sleep(spacing * time.Millisecond)
	}
	if mode == "plain" {
		baseline.wireBytes, baseline.dropped = total, dropped
	} else if !slices.Equal(baseline.dropped, dropped) {
		t.Fatal("original loss masks differ")
	}
	slices.SortStableFunc(w.arrivals, func(l, r lossEvent) int { return cmp.Compare(l.ms, r.ms) })
	seen := make([]bool, count)
	var delays, restored []int
	w.start = time.Now()
	a.receivePackets(t.Context(), w, ports.Set{}, func(dst netip.AddrPort, p, payload []byte) {
		if len(payload) < 4 {
			t.Fatal("truncated reply")
		}
		i := int(binary.BigEndian.Uint32(payload))
		if i < 0 || i >= count || dst != testTarget || !bytes.Equal(p, in[i]) || seen[i] {
			t.Fatalf("corrupt or duplicate reply %d", i)
		}
		seen[i] = true
		delay := int(time.Since(w.start).Milliseconds()) - spacing*i
		delays = append(delays, delay)
		// Exclude speculative repairs of merely delayed originals.
		if dropped[i] {
			restored = append(restored, delay)
		}
	})
	lost := 0
	for i, drop := range dropped {
		if drop {
			lost++
		} else if !seen[i] {
			t.Fatalf("missing intact reply %d", i)
		}
	}
	if lost == 0 || (mode == "plain") != (len(restored) == 0) {
		t.Fatalf("%s unexpectedly restored %d of %d", mode, len(restored), lost)
	}
	// At this rate each seeded trace has enough density for stripes.
	// Keep a margin for future tuning while catching sequential fallback.
	if mode == "interleaved" && 2*len(restored) < lost {
		t.Fatalf("recovered fewer than half of seeded losses (%d/%d)", len(restored), lost)
	}
	p95 := func(d []int) int {
		if len(d) == 0 {
			return 0
		}
		slices.Sort(d)
		return d[(95*len(d)-1)/100]
	}
	t.Logf("%s restored=%d/%d (%.2f%%) final_loss=%.2f%% p95_ms=%d restored_p95_ms=%d frames=%d bytes=%d (+%.2f%%)",
		mode, len(restored), lost, 100*float64(len(restored))/float64(lost),
		100*float64(count-len(delays))/float64(count), p95(delays), p95(restored),
		frames, total, 100*float64(total-baseline.wireBytes)/float64(baseline.wireBytes))
}
