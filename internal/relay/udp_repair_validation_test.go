package relay

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/Mergemat/continuity/internal/ports"
)

func TestUDPRepairMalformedOriginal(t *testing.T) {
	p := repairInputs()[0]
	good := append([]byte{repairFirst, 0, 0, 0, 0}, p...)
	for _, tc := range []struct {
		name string
		id   uint32
	}{
		{"same_slot", 0},
		{"future_group", 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := bytes.Clone(good)
			binary.BigEndian.PutUint32(bad[1:], tc.id)
			bad[5+3] = 0xff // Invalid SOCKS address type.
			rx := repairWire{packets: [][]byte{bad, good, good}}
			a := assembler{repair: new(repairDecoder)}
			var delivered int
			a.receivePackets(t.Context(), &rx, ports.Set{}, func(_ netip.AddrPort, packet, _ []byte) {
				if !bytes.Equal(packet, p) {
					t.Fatal("malformed original delivered")
				}
				delivered++
			})
			if delivered != 1 {
				t.Fatalf("valid original delivered %d times, want 1", delivered)
			}
		})
	}
}

func TestUDPRepairMalformedParity(t *testing.T) {
	in := repairInputs()
	w := new(repairWire)
	sender := packetSender{stream: w, repair: new(repairEncoder)}
	for _, p := range in {
		if err := sender.send(p); err != nil {
			t.Fatal(err)
		}
	}
	if len(w.packets) != repairCount+1 {
		t.Fatal("missing parity")
	}
	// Omit a short original. Even truncated parity can cover its length,
	// but the width must agree with the largest original in the group.
	for _, tc := range []struct {
		name    string
		corrupt func([]byte) []byte
	}{
		{"invalid_atyp", func(p []byte) []byte { p[7+3] ^= 0xff; return p }},
		// This passes the parity header checks but reconstructs port zero.
		{"invalid_port", func(p []byte) []byte {
			p[7+8] ^= in[0][8]
			p[7+9] ^= in[0][9]
			return p
		}},
		{"too_narrow", func(p []byte) []byte { return p[:len(p)-1] }},
		{"too_wide", func(p []byte) []byte { return append(p, 0) }},
		{"nonzero_padding", func(p []byte) []byte { p[7+len(in[0])] ^= 1; return p }},
	} {
		for _, order := range []string{"first", "last"} {
			t.Run(tc.name+"/"+order, func(t *testing.T) {
				bad := tc.corrupt(bytes.Clone(w.packets[repairCount]))
				var rx repairWire
				if order == "first" {
					rx.packets = append(rx.packets, bad)
				}
				rx.packets = append(rx.packets, w.packets[1:repairCount]...)
				if order == "last" {
					rx.packets = append(rx.packets, bad)
				}
				a := assembler{repair: new(repairDecoder)}
				var delivered int
				receive := func(_ netip.AddrPort, packet, _ []byte) {
					if !bytes.Equal(packet, in[(delivered+1)%repairCount]) {
						t.Fatalf("unexpected packet at delivery %d", delivered+1)
					}
					delivered++
				}
				a.receivePackets(t.Context(), &rx, ports.Set{}, receive)
				if delivered != repairCount-1 || a.repair.recovered != 0 {
					t.Fatalf("invalid parity produced %d deliveries, %d repairs", delivered, a.repair.recovered)
				}
				rx.packets = [][]byte{w.packets[0], w.packets[0]}
				a.receivePackets(t.Context(), &rx, ports.Set{}, receive)
				if delivered != repairCount {
					t.Fatalf("late original delivered %d times, want 1", delivered-(repairCount-1))
				}
			})
		}
	}
}
