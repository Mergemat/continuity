package relay

import (
	"bytes"
	"crypto/rand"
	"testing"
)

// TestMuxFECExhaustiveRecovery verifies GF(2^8) Cauchy RS recovery across
// every (K, P) configuration and all erasure patterns (including consecutive bursts
// and variable shard lengths).
func TestMuxFECExhaustiveRecovery(t *testing.T) {
	configs := [][2]int{
		{4, 1}, {6, 2}, {8, 2}, {6, 3}, {5, 3}, {10, 1},
	}
	for _, cfg := range configs {
		k, p := cfg[0], cfg[1]
		// Generate variable-length shards.
		orig := make([][]byte, k)
		for i := range k {
			sz := 100 + i*113
			if sz > 1200 {
				sz = 1200
			}
			orig[i] = make([]byte, sz)
			rand.Read(orig[i])
		}

		// Encode using fecEncoder.
		var enc fecEncoder
		enc.groupID = 7
		enc.targetK = k
		enc.targetP = p
		for i := range k {
			enc.addDataShard(uint64(100+i), orig[i])
		}
		var parities []fecParityPacket
		for enc.hasPending() {
			pkt, _ := enc.popPending()
			parities = append(parities, pkt)
		}
		if len(parities) != p {
			t.Fatalf("K=%d P=%d: got %d parities", k, p, len(parities))
		}

		// Test dropping every subset of size p from the K+P total packets.
		total := k + p
		drop := make([]int, p)
		var walk func(start, depth int)
		walk = func(start, depth int) {
			if depth == p {
				dropped := make([]bool, total)
				for _, idx := range drop {
					dropped[idx] = true
				}
				var dec fecDecoder
				got := map[uint64][]byte{}
				for i := range k {
					if dropped[i] {
						continue
					}
					for _, rec := range dec.onData(7, byte(i), uint64(100+i), orig[i]) {
						got[rec.pktNum] = rec.frames
					}
				}
				for j := range p {
					if dropped[k+j] {
						continue
					}
					pkt := parities[j]
					for _, rec := range dec.onParity(pkt.groupID, pkt.parityIdx, pkt.k, pkt.p, pkt.payload) {
						got[rec.pktNum] = rec.frames
					}
				}
				for i := range k {
					if !dropped[i] {
						continue
					}
					rec, ok := got[uint64(100+i)]
					if !ok {
						t.Fatalf("K=%d P=%d drop=%v: failed to recover shard %d", k, p, drop, i)
					}
					if !bytes.Equal(rec, orig[i]) {
						t.Fatalf("K=%d P=%d drop=%v: shard %d mismatch (len %d vs %d)", k, p, drop, i, len(rec), len(orig[i]))
					}
				}
				return
			}
			for idx := start; idx <= total-(p-depth); idx++ {
				drop[depth] = idx
				walk(idx+1, depth+1)
			}
		}
		walk(0, 0)
	}
}

// TestMuxFECTailFlush verifies partial-block flush recovers lost tail packets.
func TestMuxFECTailFlush(t *testing.T) {
	var enc fecEncoder
	enc.groupID = 42
	enc.targetK = 6
	enc.targetP = 2
	orig := make([][]byte, 3)
	for i := range 3 {
		orig[i] = make([]byte, 300+i*50)
		rand.Read(orig[i])
		enc.addDataShard(uint64(500+i), orig[i])
	}
	if enc.hasPending() {
		t.Fatal("emitted parity before block full")
	}
	enc.flushTail()
	if !enc.hasPending() {
		t.Fatal("flushTail did not emit parity")
	}
	pkt, _ := enc.popPending()

	var dec fecDecoder
	dec.onData(42, 0, 500, orig[0])
	// Drop shard 1 (501)!
	dec.onData(42, 2, 502, orig[2])
	recs := dec.onParity(pkt.groupID, pkt.parityIdx, pkt.k, pkt.p, pkt.payload)
	if len(recs) != 1 || recs[0].pktNum != 501 || !bytes.Equal(recs[0].frames, orig[1]) {
		t.Fatalf("tail flush recovery failed: %+v", recs)
	}
}

// TestMuxQUICHeaderStealth verifies that Flow/3 wire packets present a valid
// QUIC v1 Short Header (0x40..0x7f), hide packet numbers via AES-256 header
// protection (no plaintext 0x00000000 counters), and reject header tampering.
func TestMuxQUICHeaderStealth(t *testing.T) {
	state := muxTLS(t)
	token := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	cli, err := newMuxCipher(state, token, false)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := newMuxCipher(state, token, true)
	if err != nil {
		t.Fatal(err)
	}
	seenFirst := map[byte]bool{}
	var zeroRuns int
	for pn := uint64(1); pn <= 64; pn++ {
		var wire [muxMaxWire]byte
		plain := []byte("stealth-payload-check")
		sealed := cli.seal(wire[:], pn, plain)
		if sealed[0]&0xC0 != 0x40 {
			t.Fatalf("pkt %d: byte 0 = 0x%02x, expected QUIC Short Header (0x40..0x7f)", pn, sealed[0])
		}
		seenFirst[sealed[0]] = true
		if bytes.Equal(sealed[9:13], []byte{0, 0, 0, 0}) {
			zeroRuns++
		}
		// Tampering byte 0 or pktNum must fail authentication.
		bad := bytes.Clone(sealed)
		bad[0] ^= 0x01
		if _, _, ok := srv.open(bad); ok {
			t.Fatalf("pkt %d: accepted tampered byte 0", pn)
		}
		bad2 := bytes.Clone(sealed)
		bad2[10] ^= 0x80
		if _, _, ok := srv.open(bad2); ok {
			t.Fatalf("pkt %d: accepted tampered protected pktNum", pn)
		}
		gotPN, gotPlain, ok := srv.open(sealed)
		if !ok || gotPN != pn || !bytes.Equal(gotPlain, plain) {
			t.Fatalf("pkt %d: open failed ok=%v gotPN=%d", pn, ok, gotPN)
		}
	}
	if len(seenFirst) < 16 {
		t.Fatalf("byte 0 lacked entropy: only %d distinct values in 64 packets", len(seenFirst))
	}
	if zeroRuns > 0 {
		t.Fatalf("detected %d unmasked zero-prefix packet numbers", zeroRuns)
	}
}

// TestMuxCIDRotation verifies lock-free QUIC DCID rotation accepts both old
// and new DCIDs during the transition overlap window without dropping packets.
func TestMuxCIDRotation(t *testing.T) {
	state := muxTLS(t)
	token := [16]byte{10, 20, 30, 40, 50, 60, 70, 80, 90}
	cli, err := newMuxCipher(state, token, false)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := newMuxCipher(state, token, true)
	if err != nil {
		t.Fatal(err)
	}
	newID := muxID{0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44}
	srv.acceptNewRX(newID)

	var wire [muxMaxWire]byte
	// Packet with old DCID must still authenticate during overlap.
	oldSealed := cli.seal(wire[:], 1, []byte("before-rotate"))
	if _, got, ok := srv.open(oldSealed); !ok || string(got) != "before-rotate" {
		t.Fatal("rejected old DCID during overlap")
	}
	// After client rotates TX DCID, server must accept new DCID seamlessly.
	cli.setTXID(newID)
	newSealed := cli.seal(wire[:], 2, []byte("after-rotate"))
	if muxID(newSealed[1:9]) != newID {
		t.Fatal("wire DCID did not rotate")
	}
	if _, got, ok := srv.open(newSealed); !ok || string(got) != "after-rotate" {
		t.Fatal("rejected rotated DCID")
	}
}
