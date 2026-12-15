package relay

import (
	"bytes"
	"fmt"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/ports"
)

var retryBenchSizes = [...]int{64, 512, 960, 1350, maxPacket}

type retryBenchWire struct{ benchRepairWire }

func (w *retryBenchWire) SendDatagram(p []byte) error {
	if len(p) > 1150 {
		return errSplit
	}
	return w.benchRepairWire.SendDatagram(p)
}

// One complete packet through a warmed sender and receiver. The transport
// copies each frame into reusable storage. No network, losses or timer work.
func BenchmarkUDPRetry(b *testing.B) {
	dst := netip.MustParseAddrPort("[2606:4700:4700::1111]:443")
	header := udpHeader(nil, dst)
	for _, size := range retryBenchSizes {
		p := append(header[:len(header):len(header)], bytes.Repeat([]byte{0xa5}, size-len(header))...)
		for _, mode := range []string{"plain", "retry"} {
			b.Run(fmt.Sprintf("%d/%s", size, mode), func(b *testing.B) {
				w := new(retryBenchWire)
				s := packetSender{stream: w}
				var a assembler
				if mode == "retry" {
					s.retry, a.retry = newRetryPeer(), newRetryPeer()
					defer s.retry.close()
					defer a.retry.close()
				}
				ctx := b.Context()
				run := func(deliver func(netip.AddrPort, []byte, []byte)) {
					if err := s.send(p); err != nil {
						b.Fatal(err)
					}
					a.receivePackets(ctx, w, ports.Set{}, deliver)
				}
				delivered := 0
				check := func(addr netip.AddrPort, packet, payload []byte) {
					if addr != dst || !bytes.Equal(packet, p) || !bytes.Equal(payload, p[len(header):]) {
						b.Fatal("bad delivery")
					}
					delivered++
				}
				warm := max(retrySlots, retryPages*(retryPageSize/size))
				for range warm {
					run(check)
				}
				split := size > 1150
				if delivered != warm || split && a.joined != uint64(warm) || !split && a.halves != 0 {
					b.Fatal("incorrect warmup")
				}
				delivered, w.sentBytes = 0, 0
				count := func(netip.AddrPort, []byte, []byte) { delivered++ }
				b.SetBytes(int64(size))
				b.ReportAllocs()
				for b.Loop() {
					run(count)
				}
				if delivered != b.N {
					b.Fatalf("delivered %d of %d", delivered, b.N)
				}
				b.ReportMetric(float64(w.sentBytes)/float64(b.N)-float64(size), "extra-B/op")
			})
		}
	}
}

// Model the periodic pruning of a continuous 1000-packet/s sender.
// Report storage immediately after pruning one full sequence window,
// including peer and slot structs but excluding allocator and channel overhead.
func BenchmarkUDPRetryCache(b *testing.B) {
	for _, size := range retryBenchSizes {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			p := make([]byte, size)
			var c retryCache
			now := time.Now()
			for range retrySlots {
				now = now.Add(time.Millisecond)
				c.remember(now, p)
			}
			c.prune(now)
			c.mu.Lock()
			retained := reflect.TypeFor[retryPeer]().Size() + uintptr(c.spareCount*retryPageSize)
			live := 0
			for _, e := range c.slots {
				if e != nil {
					retained += reflect.TypeFor[retryCacheEntry]().Size()
					if c.payload(e) != nil {
						live++
					}
				}
			}
			for _, page := range c.pages {
				if page != nil {
					retained += retryPageSize
				}
			}
			c.mu.Unlock()
			next := now.Add(retryLifetime / 4)
			b.ReportAllocs()
			for b.Loop() {
				now = now.Add(time.Millisecond)
				c.remember(now, p)
				if !now.Before(next) {
					c.prune(now)
					next = now.Add(retryLifetime / 4)
				}
			}
			b.ReportMetric(float64(retained)/1024, "postprune-KiB")
			b.ReportMetric(float64(live), "live-packets")
		})
	}
}
