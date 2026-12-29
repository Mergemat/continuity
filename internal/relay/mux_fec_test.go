package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	randv2 "math/rand/v2"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"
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

// TestMuxColdStartHighLossHighRTT simulates the real-world ISIF path:
// cold 10 MB downloads over 100 Mbps / 140 ms RTT with 12-20% loss & jitter,
// plus clean 200 Mbps / 40 ms fiber, measuring goodput and verifying zero
// double-retransmit/loss-inflation collapse.
func TestMuxColdStartHighLossHighRTT(t *testing.T) {
	state := muxTLS(t)
	cases := []struct {
		name     string
		rateMbps float64
		oneWay   time.Duration
		jitter   time.Duration
		downLoss int
		upLoss   int
		queueCap time.Duration
		minMbps  float64
	}{
		{"clean-200M-40ms", 200, 20 * time.Millisecond, 0, 0, 0, 80 * time.Millisecond, 145},
		{"isif-100M-140ms-12pct", 100, 70 * time.Millisecond, 0, 12, 3, 120 * time.Millisecond, 48},
		{"isif-100M-140ms-12pct-jitter", 100, 70 * time.Millisecond, 20 * time.Millisecond, 12, 3, 120 * time.Millisecond, 45},
		{"harsh-100M-140ms-20pct", 100, 70 * time.Millisecond, 10 * time.Millisecond, 20, 5, 120 * time.Millisecond, 40},
		{"slow-20M-60ms-smallbuf", 20, 30 * time.Millisecond, 5 * time.Millisecond, 2, 1, 50 * time.Millisecond, 14},
	}

	const transferBytes = 10 * 1000 * 1000 // 10 MB (exact celare nodes bench size)
	payload := make([]byte, transferBytes)
	rand.Read(payload)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				token := [16]byte{1, 2, 3, 4, 5, 6, 7, 8}
				cliC, err := newMuxCipher(state, token, false)
				if err != nil {
					t.Fatal(err)
				}
				srvC, err := newMuxCipher(state, token, true)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				srvSess := newMuxSession(ctx, srvC, true, func(_ context.Context, st *muxStream, _ netip.AddrPort, _ bool) bool {
					go func() {
						defer st.Close()
						_, _ = st.Write(payload)
						_ = st.CloseWrite()
					}()
					return true
				})
				cliSess := newMuxSession(ctx, cliC, false, nil)

				type deliv struct {
					at  time.Time
					pkt []byte
				}
				var pipeWG sync.WaitGroup
				var randDrops, qDrops int64
				simPipe := func(dst *muxSession, rateMbps float64, oneWay, jitter, queueCap time.Duration, lossPct int, seed uint64, countDrops bool) func([]byte) error {
					var mu sync.Mutex
					var nextSend time.Time
					var lastAt time.Time
					rng := randv2.New(randv2.NewPCG(seed, seed+1))
					inCh := make(chan deliv, 16384)
					pipeWG.Add(1)
					go func() {
						defer pipeWG.Done()
						var scratch [muxMaxAckRanges]ackRange
						for {
							select {
							case <-ctx.Done():
								return
							case d := <-inCh:
								if w := time.Until(d.at); w > 0 {
									timer := time.NewTimer(w)
									select {
									case <-timer.C:
									case <-ctx.Done():
										timer.Stop()
										return
									}
								}
								dst.handlePacket(d.pkt, netip.AddrPort{}, scratch[:])
							}
						}
					}()
					return func(b []byte) error {
						cp := bytes.Clone(b)
						mu.Lock()
						now := time.Now()
						if nextSend.Before(now) {
							nextSend = now
						}
						ser := time.Duration(float64(len(cp)*8) / (rateMbps * 1e6) * float64(time.Second))
						if nextSend.Add(ser).Sub(now) > queueCap {
							if countDrops {
								qDrops++
							}
							mu.Unlock()
							return nil
						}
						nextSend = nextSend.Add(ser)
						// Apply random link loss after bottleneck serialization (realistic ISP link).
						if lossPct > 0 && rng.IntN(100) < lossPct {
							if countDrops {
								randDrops++
							}
							mu.Unlock()
							return nil
						}
						jit := time.Duration(0)
						if jitter > 0 {
							jit = time.Duration(rng.Int64N(int64(jitter)))
						}
						at := nextSend.Add(oneWay + jit)
						if at.Before(lastAt) {
							at = lastAt
						}
						lastAt = at
						mu.Unlock()
						select {
						case inCh <- deliv{at: at, pkt: cp}:
						default:
						}
						return nil
					}
				}

				srvSess.sendRaw = simPipe(cliSess, tc.rateMbps, tc.oneWay, tc.jitter, tc.queueCap, tc.downLoss, 42, true)
				cliSess.sendRaw = simPipe(srvSess, tc.rateMbps, tc.oneWay, tc.jitter/2, tc.queueCap, tc.upLoss, 99, false)

				go srvSess.runTX()
				go cliSess.runTX()
				go cliSess.runClientHandshake()
				defer func() {
					cliSess.Close()
					srvSess.Close()
					cancel()
					pipeWG.Wait()
				}()

				if !cliSess.waitReady(ctx, 2*time.Second) {
					t.Fatal("handshake did not complete")
				}
				t0 := time.Now()
				st, err := cliSess.OpenStream(netip.MustParseAddrPort("1.1.1.1:443"), false)
				if err != nil {
					t.Fatal(err)
				}
				n, err := io.Copy(io.Discard, st)
				dur := time.Since(t0)
				st.Close()
				if err != nil || n != transferBytes {
					t.Fatalf("download failed: n=%d err=%v", n, err)
				}
				mbps := float64(n*8) / dur.Seconds() / 1e6
				srvSess.mu.Lock()
				stSent := srvSess.tracker.totalSent
				stLost := srvSess.tracker.totalLost
				stFec := srvSess.tracker.peerFecRecovered
				ccLoss := srvSess.cc.lossRate
				ccUnrec := srvSess.cc.unrecLossRate
				ccMaxBw := srvSess.cc.maxBw * 8 / 1e6
				ccState := srvSess.cc.state
				wirePkts := srvSess.nextPktNum
				srvSess.mu.Unlock()
				t.Logf("%s -> %.1f Mbps (%v) | data=%d wire=%d lost=%d fecRec=%d randDrop=%d qDrop=%d loss=%.1f%% unrec=%.1f%% maxBw=%.1fM st=%d",
					tc.name, mbps, dur.Round(time.Millisecond), stSent, wirePkts, stLost, stFec, randDrops, qDrops, ccLoss*100, ccUnrec*100, ccMaxBw, ccState)
				if mbps < tc.minMbps {
					t.Errorf("%s too slow: %.1f Mbps < %.1f Mbps", tc.name, mbps, tc.minMbps)
				}
			})
		})
	}
}

// TestMuxThrottledLinkInteractiveLatency verifies that on a slow/policed link
// (1.6-2 Mbps, 70ms RTT, shallow buffer — typical of ISP UDP throttling),
// bulk downloads do not trigger a congestion-collapse death spiral or starve
// concurrent interactive streams (DoH DNS / TLS handshakes).
func TestMuxThrottledLinkInteractiveLatency(t *testing.T) {
	state := muxTLS(t)
	cases := []struct {
		name     string
		rateMbps float64
		oneWay   time.Duration
		queueCap time.Duration
		lossPct  int
	}{
		{"policed-1.6M-70ms-shallow", 1.6, 35 * time.Millisecond, 60 * time.Millisecond, 2},
		{"policed-2.0M-70ms-tinybuf", 2.0, 35 * time.Millisecond, 25 * time.Millisecond, 3},
	}

	bulkPayload := make([]byte, 400*1024) // 400 KiB per bulk stream
	rand.Read(bulkPayload)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				token := [16]byte{9, 8, 7, 6, 5, 4, 3, 2}
				cliC, err := newMuxCipher(state, token, false)
				if err != nil {
					t.Fatal(err)
				}
				srvC, err := newMuxCipher(state, token, true)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				// Port 443 -> bulk download; Port 853 -> interactive echo (simulates DoH/DNS).
				srvSess := newMuxSession(ctx, srvC, true, func(_ context.Context, st *muxStream, dst netip.AddrPort, _ bool) bool {
					go func() {
						defer st.Close()
						if dst.Port() == 853 {
							var buf [512]byte
							for {
								n, err := st.Read(buf[:])
								if n > 0 {
									if _, we := st.Write(buf[:n]); we != nil {
										return
									}
								}
								if err != nil {
									return
								}
							}
						}
						_, _ = st.Write(bulkPayload)
						_ = st.CloseWrite()
					}()
					return true
				})
				cliSess := newMuxSession(ctx, cliC, false, nil)

				type deliv struct {
					at  time.Time
					pkt []byte
				}
				var pipeWG sync.WaitGroup
				var qDrops, randDrops int64
				simPipe := func(dst *muxSession, rateMbps float64, oneWay, queueCap time.Duration, lossPct int, seed uint64, count bool) func([]byte) error {
					var mu sync.Mutex
					var nextSend, lastAt time.Time
					rng := randv2.New(randv2.NewPCG(seed, seed+1))
					inCh := make(chan deliv, 16384)
					pipeWG.Add(1)
					go func() {
						defer pipeWG.Done()
						var scratch [muxMaxAckRanges]ackRange
						for {
							select {
							case <-ctx.Done():
								return
							case d := <-inCh:
								if w := time.Until(d.at); w > 0 {
									timer := time.NewTimer(w)
									select {
									case <-timer.C:
									case <-ctx.Done():
										timer.Stop()
										return
									}
								}
								dst.handlePacket(d.pkt, netip.AddrPort{}, scratch[:])
							}
						}
					}()
					return func(b []byte) error {
						cp := bytes.Clone(b)
						mu.Lock()
						now := time.Now()
						if nextSend.Before(now) {
							nextSend = now
						}
						ser := time.Duration(float64(len(cp)*8) / (rateMbps * 1e6) * float64(time.Second))
						if nextSend.Add(ser).Sub(now) > queueCap {
							if count {
								qDrops++
							}
							mu.Unlock()
							return nil
						}
						nextSend = nextSend.Add(ser)
						if lossPct > 0 && rng.IntN(100) < lossPct {
							if count {
								randDrops++
							}
							mu.Unlock()
							return nil
						}
						at := nextSend.Add(oneWay)
						if at.Before(lastAt) {
							at = lastAt
						}
						lastAt = at
						mu.Unlock()
						select {
						case inCh <- deliv{at: at, pkt: cp}:
						default:
						}
						return nil
					}
				}

				srvSess.sendRaw = simPipe(cliSess, tc.rateMbps, tc.oneWay, tc.queueCap, tc.lossPct, 101, true)
				cliSess.sendRaw = simPipe(srvSess, tc.rateMbps, tc.oneWay, tc.queueCap, tc.lossPct, 202, false)

				go srvSess.runTX()
				go cliSess.runTX()
				go cliSess.runClientHandshake()
				defer func() {
					cliSess.Close()
					srvSess.Close()
					cancel()
					pipeWG.Wait()
				}()

				if !cliSess.waitReady(ctx, 2*time.Second) {
					t.Fatal("handshake did not complete")
				}

				// Open persistent interactive DoH-like stream.
				doh, err := cliSess.OpenStream(netip.MustParseAddrPort("1.1.1.1:853"), false)
				if err != nil {
					t.Fatal(err)
				}
				defer doh.Close()

				// Start 2 concurrent bulk downloads.
				var bulkWG sync.WaitGroup
				bulkDone := make(chan struct{})
				for range 2 {
					bulkWG.Add(1)
					go func() {
						defer bulkWG.Done()
						st, err := cliSess.OpenStream(netip.MustParseAddrPort("1.1.1.1:443"), false)
						if err != nil {
							return
						}
						defer st.Close()
						_, _ = io.Copy(io.Discard, st)
					}()
				}
				go func() {
					bulkWG.Wait()
					close(bulkDone)
				}()

				// Probe interactive DoH RTT every 250ms while bulk downloads run.
				req := bytes.Repeat([]byte("Q"), 96)
				var resp [96]byte
				var maxRTT time.Duration
				probes := 0
				tStart := time.Now()
				for probes < 12 {
					select {
					case <-bulkDone:
						goto finished
					default:
					}
					p0 := time.Now()
					if _, err := doh.Write(req); err != nil {
						t.Fatalf("doh write: %v", err)
					}
					if _, err := io.ReadFull(doh, resp[:]); err != nil {
						t.Fatalf("doh read: %v", err)
					}
					rtt := time.Since(p0)
					if rtt > maxRTT {
						maxRTT = rtt
					}
					probes++
					time.Sleep(250 * time.Millisecond)
				}
			finished:
				<-bulkDone
				dur := time.Since(tStart)
				mbps := float64(2*len(bulkPayload)*8) / dur.Seconds() / 1e6
				srvSess.mu.Lock()
				sent := srvSess.tracker.totalSent
				lost := srvSess.tracker.totalLost
				wire := srvSess.nextPktNum
				maxBw := srvSess.cc.maxBw * 8 / 1e6
				pace := srvSess.cc.pacingRate * 8 / 1e6
				srvSess.mu.Unlock()
				t.Logf("%s -> %.2f Mbps (%v) | probes=%d maxInteractiveRTT=%v | data=%d wire=%d lost=%d qDrop=%d randDrop=%d maxBw=%.2fM pace=%.2fM",
					tc.name, mbps, dur.Round(time.Millisecond), probes, maxRTT.Round(time.Millisecond), sent, wire, lost, qDrops, randDrops, maxBw, pace)
				if maxRTT > 1200*time.Millisecond {
					t.Errorf("interactive latency collapsed under bulk load: maxRTT=%v > 1.2s", maxRTT.Round(time.Millisecond))
				}
				if mbps < tc.rateMbps*0.55 {
					t.Errorf("goodput too low: %.2f Mbps < %.2f Mbps", mbps, tc.rateMbps*0.55)
				}
			})
		})
	}
}
