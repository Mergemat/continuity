package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mergemat/continuity/internal/ports"
)

type repairWire struct {
	packets    [][]byte
	failParity bool
}

func (w *repairWire) SendDatagram(p []byte) error {
	if w.failParity && p[0] == repairParity {
		return io.ErrClosedPipe
	}
	w.packets = append(w.packets, bytes.Clone(p))
	return nil
}
func (w *repairWire) ReceiveDatagram(context.Context) ([]byte, error) {
	if len(w.packets) == 0 {
		return nil, io.EOF
	}
	b := w.packets[0]
	w.packets = w.packets[1:]
	return b, nil
}

func repairInputs() [][]byte {
	var in [][]byte
	for i, size := range []int{32, 1200, 1350, 32, 1200, 1350} {
		in = append(in, append(udpHeader(nil, testTarget), bytes.Repeat([]byte{byte(i + 1)}, size)...))
	}
	return in
}

func TestUDPRepair(t *testing.T) {
	in := repairInputs()
	w := new(repairWire)
	sender := packetSender{stream: w, repair: new(repairEncoder)}
	for i, p := range in {
		if err := sender.send(p); err != nil || !bytes.Equal(w.packets[i][5:], p) {
			t.Fatal("queued or changed original", err)
		}
	}
	if len(w.packets) != 7 {
		t.Fatal("parity missing")
	}
	// Exercise every possible loss, either ordering of parity, duplicate
	// originals, a duplicate parity and an original delayed past repair.
	for lost := range 6 {
		for _, reverse := range []bool{false, true} {
			var rx repairWire
			for i, p := range w.packets {
				if i != lost {
					rx.packets = append(rx.packets, p, p)
				}
			}
			if reverse {
				slices.Reverse(rx.packets)
			}
			rx.packets = append(rx.packets, w.packets[lost])
			a := assembler{repair: new(repairDecoder)}
			var seen [6]bool
			a.receivePackets(t.Context(), &rx, ports.Set{}, func(dst netip.AddrPort, p, payload []byte) {
				i := int(payload[0]) - 1
				if dst != testTarget || i < 0 || i >= 6 || seen[i] || !bytes.Equal(p, in[i]) {
					t.Fatal("bad or duplicate recovery", lost, i)
				}
				seen[i] = true
			})
			if slices.Contains(seen[:], false) || a.repair.recovered != 1 || a.repair.parity != 1 {
				t.Fatal("incomplete recovery", lost, reverse, seen)
			}
		}
	}
	var d repairDecoder
	now := time.Now()
	for _, p := range w.packets[2:] {
		if _, r := d.accept(p, now); r != nil {
			t.Fatal("guessed two losses")
		}
	}
	if _, r := d.accept(w.packets[0], now.Add(2*time.Second)); r != nil {
		t.Fatal("repaired expired group")
	}
}

func TestUDPRepairLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := new(repairWire)
		sender := packetSender{stream: w, repair: new(repairEncoder)}
		in := repairInputs()
		for i := range 6 {
			if i == 3 {
				time.Sleep(time.Second)
			}
			if err := sender.send(in[i]); err != nil {
				t.Fatal(err)
			}
		}
		if len(w.packets) != 6 {
			t.Fatal("parity on sparse traffic")
		}
		time.Sleep(time.Second)
		for i := range 6 {
			if err := sender.send(in[i/5]); err != nil {
				t.Fatal(err)
			}
		}
		if len(w.packets) != 12 {
			t.Fatal("excessive overhead")
		}
		w.failParity = true
		for _, p := range in {
			if err := sender.send(p); err != nil {
				t.Fatal("parity failure broke originals", err)
			}
		}
		if len(w.packets) != 18 {
			t.Fatal("originals lost")
		}
	})
}

func TestUDPRepairFragmented(t *testing.T) {
	w := new(limitedPath)
	sender := packetSender{stream: w, repair: new(repairEncoder)}
	var in [][]byte
	for i := range 6 {
		p := append(udpHeader(nil, testTarget), bytes.Repeat([]byte{byte(i)}, maxPayload)...)
		in = append(in, p)
		if err := sender.send(p); err != nil {
			t.Fatal(err)
		}
	}
	if len(w.packets) != 14 {
		t.Fatal("incorrect fragmentation")
	}
	// Drop just one half, reverse the remaining fragments within each pair.
	var rx repairWire
	for i := 0; i < 14; i += 2 {
		rx.packets = append(rx.packets, w.packets[i+1])
		if i != 2 {
			rx.packets = append(rx.packets, w.packets[i])
		}
	}
	a := assembler{repair: new(repairDecoder)}
	var seen [6]bool
	a.receivePackets(t.Context(), &rx, ports.Set{}, func(dst netip.AddrPort, p, b []byte) {
		if !bytes.Equal(p, in[b[0]]) || seen[b[0]] {
			t.Fatal("corrupt fragment")
		}
		seen[b[0]] = true
	})
	if slices.Contains(seen[:], false) || a.repair.recovered != 1 || a.halves != 13 || a.joined != 6 {
		t.Fatal("fragment recovery failed", seen)
	}
}

func TestUDPRepairWindow(t *testing.T) {
	var d repairDecoder
	now := time.Now()
	p := append([]byte{3, 0, 0, 0, 0}, repairInputs()[0]...)
	for _, id := range []uint32{^uint32(0), 0, 1, 16} {
		binary.BigEndian.PutUint32(p[1:], id)
		if b, _ := d.accept(p, now); b == nil {
			t.Fatal("rejected fresh group", id)
		}
	}
	binary.BigEndian.PutUint32(p[1:], 0)
	if b, r := d.accept(p, now); b != nil || r != nil {
		t.Fatal("late duplicate")
	}
	for _, bad := range [][]byte{nil, {3}, p[:6], {9, 0, 0, 0, 1, 0, 1}, make([]byte, maxRepair+1)} {
		if b, r := d.accept(bad, now); b != nil || r != nil {
			t.Fatal("bad repair accepted")
		}
	}
}
