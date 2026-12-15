package relay

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// Exercise the real frame layout, including three group IDs that straddle
// uint32 rollover. Decode every possible contiguous three-original outage.
func TestUDPRepairStriped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := new(repairWire)
		const start uint32 = ^uint32(0) - 2
		s := packetSender{stream: w, repair: &repairEncoder{group: start}}
		send := func(i int) []byte {
			p := append(udpHeader(nil, testTarget), bytes.Repeat([]byte{byte(i)}, []int{32, 1200, 1350}[i%3])...)
			n := len(w.packets)
			if err := s.send(p); err != nil || len(w.packets) == n || !bytes.Equal(w.packets[n][5:], p) {
				t.Fatal("corrupt or queued original", i, err)
			}
			time.Sleep(5 * time.Millisecond)
			return p
		}
		for i := range repairCount {
			send(i)
		}
		if len(w.packets) != 7 {
			t.Fatal("first group must protect short flows")
		}
		w.packets = nil
		var data [18][]byte
		for i := range data {
			data[i] = send(i)
		}
		var orig, parity [][]byte
		for _, b := range w.packets {
			if b[0] == repairParity {
				parity = append(parity, b)
				continue
			}
			i := len(orig)
			if binary.BigEndian.Uint32(b[1:]) != start+1+uint32(i%3) || b[0] != repairFirst+byte(i/3) {
				t.Fatal("wrong group", i)
			}
			orig = append(orig, b)
		}
		if len(orig) != len(data) || len(parity) != 3 {
			t.Fatal("incomplete cohort", len(orig), len(parity))
		}
		for first := 0; first+3 <= len(orig); first++ {
			var d repairDecoder
			seen := make([]bool, len(data))
			delivered := func(p []byte) {
				if p == nil {
					return
				}
				i := int(p[10])
				if i >= len(data) || seen[i] || !bytes.Equal(data[i], p) {
					t.Fatalf("invalid or repeated reply %d", i)
				}
				seen[i] = true
			}
			feed := func(b []byte) {
				a, r := d.accept(b, time.Now())
				delivered(a)
				delivered(r)
			}
			for i, b := range orig {
				if i < first || i >= first+3 {
					feed(b)
				}
			}
			for _, b := range parity {
				feed(b)
			}
			if slices.Contains(seen, false) {
				t.Fatalf("could not recover three losses at %d", first)
			}
			for _, b := range orig[first : first+3] {
				feed(b)
			}
		}
	})
}

func TestUDPRepairPacing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := new(repairWire)
		s := packetSender{stream: w, repair: new(repairEncoder)}
		p := repairInputs()[0]
		send := func(n int, interval time.Duration) {
			for range n {
				if err := s.send(p); err != nil {
					t.Fatal(err)
				}
				time.Sleep(interval)
			}
		}
		send(6, 25*time.Millisecond)
		send(6, 5*time.Millisecond)
		if len(w.packets) != 14 || w.packets[13][0] != repairParity {
			t.Fatal("interleaving after slow start")
		}
		w.packets = nil
		send(3, 5*time.Millisecond)
		for i, b := range w.packets {
			if binary.BigEndian.Uint32(b[1:]) != uint32(2+i) || b[0] != repairFirst {
				t.Fatal("missing stripes")
			}
		}
		time.Sleep(repairWindow)
		w.packets = nil
		send(6, 5*time.Millisecond)
		if len(w.packets) != 7 || w.packets[6][0] != repairParity || binary.BigEndian.Uint32(w.packets[6][1:]) != 5 {
			t.Fatal("stale group after gap")
		}
	})
}
