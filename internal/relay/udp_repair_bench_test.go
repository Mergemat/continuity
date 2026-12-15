package relay

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"testing"

	"github.com/Mergemat/continuity/internal/ports"
)

// Reuse frame storage so transport allocations don't mask relay allocations.
type benchRepairWire struct {
	frames                   [repairCount + 3][]byte
	read, written, sentBytes int
}

func (w *benchRepairWire) SendDatagram(p []byte) error {
	w.frames[w.written] = append(w.frames[w.written][:0], p...)
	w.written++
	w.sentBytes += len(p)
	return nil
}

func (w *benchRepairWire) ReceiveDatagram(context.Context) ([]byte, error) {
	if w.read == w.written {
		w.read, w.written = 0, 0
		return nil, io.EOF
	}
	w.read++
	return w.frames[w.read-1], nil
}

// One operation sends and receives six mixed-size UDP replies without loss
// or fragmentation. Byte counts include SOCKS headers and exclude QUIC.
func BenchmarkUDPRepair(b *testing.B) {
	in := repairInputs()
	base := 0
	for _, p := range in {
		base += len(p)
	}
	for _, mode := range []string{"plain", "xor6", "interleaved"} {
		b.Run(mode, func(b *testing.B) {
			w := new(benchRepairWire)
			s := packetSender{stream: w}
			var a assembler
			if mode != "plain" {
				s.repair = new(repairEncoder)
				a.repair = new(repairDecoder)
			}
			ctx := b.Context()
			run := func(deliver func(netip.AddrPort, []byte, []byte)) {
				if mode == "xor6" {
					s.repair.depth = 1
				}
				for _, p := range in {
					if err := s.send(p); err != nil {
						b.Fatal(err)
					}
				}
				a.receivePackets(ctx, w, ports.Set{}, deliver)
			}
			n := 0
			run(func(dst netip.AddrPort, p, payload []byte) {
				if n >= len(in) || dst != testTarget || !bytes.Equal(p, in[n]) ||
					!bytes.Equal(payload, in[n][len(udpHeader(nil, testTarget)):]) {
					b.Fatalf("bad delivery at index %d", n)
				}
				n++
			})
			if n != len(in) || a.repair != nil && a.repair.parity != 1 {
				b.Fatalf("incomplete group, delivered %d packets", n)
			}
			n, w.sentBytes = 0, 0
			count := func(netip.AddrPort, []byte, []byte) { n++ }
			b.ReportAllocs()
			for b.Loop() {
				run(count)
			}
			if n != b.N*len(in) {
				b.Fatalf("delivered %d packets, want %d", n, b.N*len(in))
			}
			extra := float64(w.sentBytes)/float64(b.N) - float64(base)
			b.ReportMetric(extra, "extra-B/op")
			b.ReportMetric(100*extra/float64(base), "overhead-%")
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(n), "ns/packet")
		})
	}
}
