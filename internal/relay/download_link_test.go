package relay

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mergemat/continuity/internal/flowwire"
)

// Drive the actual sender, receiver and ACK timers using virtual time.
// A finite queue drops excess traffic instead of hiding it in a long delay.
type downloadLink struct {
	delay                time.Duration
	deferActivation      bool
	dropFirst            int
	lossStart, lossCount int
	mbps                 int
	after                int
	next                 time.Time
	bytes, dropped       int
	burst                bool
	packets              int
}

func (l *downloadLink) send(peer *datagramLink, receive func([]byte)) func([]byte) error {
	// Match the socket's single reader, even though each timer runs
	// its callback in a different goroutine.
	var reader sync.Mutex
	return func(p []byte) error {
		now := time.Now()
		l.bytes += len(p)
		if l.dropped < l.dropFirst {
			l.dropped++
			return nil
		}
		if l.after > 0 && l.bytes >= 250000 {
			l.mbps = l.after
		}
		if l.lossCount > 0 {
			l.packets++
			if offset := l.packets%331 - l.lossStart; offset >= 0 && offset < l.lossCount {
				l.dropped++
				return nil
			}
		}
		if l.burst {
			// Lose a contiguous group and delay the resumption of service.
			// Preserve packet order for anything already in the queue.
			l.packets++
			pos := l.packets % 256
			if pos >= 128 && pos < 154 {
				l.dropped++
				return nil
			}
			if end := now.Add(40 * time.Millisecond); pos == 154 && l.next.Before(end) {
				l.next = end
			}
		}
		if l.next.Sub(now) > 60*time.Millisecond {
			l.dropped++
			return nil
		}
		if l.next.Before(now) {
			l.next = now
		}
		l.next = l.next.Add(time.Duration(8*len(p)) * time.Microsecond / time.Duration(l.mbps))
		packet := bytes.Clone(p)
		delay := l.delay
		if delay == 0 {
			delay = 150 * time.Millisecond
		}
		time.AfterFunc(l.next.Sub(now)+delay, func() {
			reader.Lock()
			defer reader.Unlock()
			if data, ok := peer.open(packet); ok {
				receive(data[streamPrefix:])
			}
		})
		return nil
	}
}

type downloadSink struct {
	bytes.Buffer
	end time.Time
}

func (w *downloadSink) Write(p []byte) (int, error) { w.end = time.Now(); return w.Buffer.Write(p) }
func (*downloadSink) Close() error                  { return nil }

func downloadTLS(t *testing.T) *tls.ConnectionState {
	t.Helper()
	f := newFixture(t, 4, nil)
	f.check(t)
	path := f.client.flow.live
	req, err := f.client.flowRequest(t.Context(), path, http.MethodHead)
	if err != nil {
		t.Fatal(err)
	}
	res, err := path.h.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.TLS
}

func TestDownloadLink(t *testing.T) {
	state := downloadTLS(t)
	payload := make([]byte, 1000000)
	rng := rand.New(rand.NewPCG(7, 42))
	for i := range payload {
		payload[i] = byte(rng.Uint32())
	}
	// Warm the shared path, change capacity during the second transfer,
	// then check that a third transfer uses the new rate.
	for i, rates := range [][2]int{
		{2, 2}, {5, 5}, {10, 10}, {20, 20}, {50, 50}, {100, 100},
		{50, 5}, {20, 5}, {10, 2}, {50, 10}, {10, 5}, {20, 2}, {50, 2}, {5, 2}, {5, 50}, {5, 20},
	} {
		rate, after := rates[0], rates[1]
		t.Run(fmt.Sprintf("%d-to-%dMbps", rate, after), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var shared downloadPath
				shared.expanded = true
				for pass := range 3 {
					token := [16]byte{42, byte(i), byte(pass)}
					down := downloadLink{mbps: rate}
					switch pass {
					case 1:
						down.after = after
					case 2:
						down.mbps = after
					}
					duration := runDownload(t, state, token, &shared, &down, payload)
					if pass == 1 && after < rate {
						// Some packets have already left before feedback can
						// report the drop. Bound retries and recovery time.
						if duration > 6*time.Second || down.bytes > 1900000 {
							t.Fatal("slow recovery", duration, down.bytes)
						}
					} else if down.dropped != 0 || down.bytes > 1100000 {
						t.Fatalf("pass %d exceeded path capacity: %d drops, %d bytes", pass, down.dropped, down.bytes)
					}
					if pass == 2 && rate < after && duration > 1600*time.Millisecond {
						t.Fatal("stuck at lower rate", duration)
					}
					if pass == 0 && rate >= 50 && duration > 1400*time.Millisecond {
						t.Fatal("slow startup", duration)
					}
					t.Logf("pass=%d body=%v wire=%d dropped=%d window=%d", pass, duration.Round(time.Millisecond), down.bytes, down.dropped, shared.current())
				}
			})
		})
	}

	t.Run("repeated-bursts", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			shared := downloadPath{expanded: true}
			large := bytes.Repeat(payload, 4)
			for pass := range 3 {
				down := downloadLink{mbps: 20, burst: pass > 0}
				duration := runDownload(t, state, [16]byte{43, byte(pass)}, &shared, &down, large)
				if duration > 4*time.Second || pass > 0 && down.dropped < 300 {
					t.Fatal("backoff on burst losses", duration, down.dropped)
				}
			}
		})
	})
}

func downloadPeers(t *testing.T, state *tls.ConnectionState, token [16]byte, shared *downloadPath, down *downloadLink, sink *downloadSink) (*downloadSender, *downloadReceiver, func()) {
	t.Helper()
	tx, err := newDatagram(state, token, true)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := newDatagram(state, token, false)
	if err != nil {
		t.Fatal(err)
	}
	s := newDownloadSender(downloadPipe{1, tx}, shared)
	if !down.deferActivation {
		s.activate()
	}
	q := downloadInbox{pipe: downloadPipe{1, rx}, queue: make(chan []byte, 256), expanded: true, history: shared.history}
	up := downloadLink{mbps: 5, delay: down.delay}
	tx.send = down.send(rx, func(p []byte) { q.queue <- p })
	rx.send = up.send(tx, s.control)
	r, stop := q.start(t.Context(), sink)
	return s, r, stop
}

func runDownload(t *testing.T, state *tls.ConnectionState, token [16]byte, shared *downloadPath, down *downloadLink, payload []byte) time.Duration {
	t.Helper()
	var sink downloadSink
	s, _, stop := downloadPeers(t, state, token, shared, down, &sink)
	blocks := make(chan *downloadBlock, 1+len(payload)/(flowwire.MaxPayload-downloadPrefix))
	recycle := make(chan *downloadBlock, cap(blocks))
	for data := payload; len(data) > 0; {
		b := new(downloadBlock)
		b.n = copy(b.data[:flowwire.MaxPayload-downloadPrefix], data)
		data = data[b.n:]
		if len(data) == 0 {
			b.err = io.EOF
		}
		blocks <- b
	}
	start := time.Now()
	err := s.transfer(t.Context(), blocks, recycle, func(_ uint64, p []byte) error {
		if len(p) > 0 {
			return fmt.Errorf("unexpected fallback after %v", time.Since(start))
		}
		return nil
	})
	stop()
	if err != nil || !bytes.Equal(sink.Bytes(), payload) {
		t.Fatalf("delivered %d bytes, %v", sink.Len(), err)
	}
	return sink.end.Sub(start)
}

func TestDownloadReorderedReceiptRange(t *testing.T) {
	state := downloadTLS(t)
	tx, err := newDatagram(state, [16]byte{132}, false)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := newDatagram(state, [16]byte{132}, true)
	if err != nil {
		t.Fatal(err)
	}
	r := downloadReceiver{local: io.Discard, expanded: true, deepHistory: true, pipe: &downloadPipe{1, tx}}
	var got [][2]uint64
	tx.send = func(wire []byte) error {
		data, ok := rx.open(bytes.Clone(wire))
		if !ok || len(data) != streamPrefix+ackSize {
			t.Fatal("invalid receipt")
		}
		a := data[streamPrefix:]
		got = append(got, [2]uint64{binary.BigEndian.Uint64(a[8:]), binary.BigEndian.Uint64(a[16:])})
		return nil
	}
	// 10 still fits under 73. Flush before 74 pushes it out of
	// the bitmap, then send the distant repair 9 on its own.
	for _, id := range []uint64{12, 10, 11, 73, 74, 9} {
		if err := r.deliver(append(binary.BigEndian.AppendUint64(nil, id), 1)); err != nil {
			t.Fatal(err)
		}
	}
	want := [][2]uint64{{73, 7<<61 | 1}, {74, 3<<62 | 3}, {9, 0}}
	if len(got) != len(want) || r.unreported != 0 {
		t.Fatal(got, r.unreported)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("receipt %d: got %x want %x", i, got[i], want[i])
		}
	}
}

// A small fraction of late packets should not turn a lossless link into
// a stream of individual receipts, retransmissions and extra parity rows.
func TestDownloadReorderedBatches(t *testing.T) {
	state := downloadTLS(t)
	synctest.Test(t, func(t *testing.T) {
		const rtt = 75 * time.Millisecond
		p := downloadPath{expanded: true, history: true, window: 1024, base: rtt, last: time.Now(), spacing: 130 * time.Microsecond}
		var sink downloadSink
		down := downloadLink{delay: rtt / 2, mbps: 100}
		s, r, stop := downloadPeers(t, state, [16]byte{131}, &p, &down, &sink)
		defer stop()
		send, report := s.pipe.link.send, r.pipe.link.send
		var packets, receipts int
		s.pipe.link.send = func(b []byte) error {
			down.delay = rtt / 2
			packets++
			if packets > 32 && packets%9 == 0 {
				down.delay += 3 * time.Millisecond
			}
			return send(b)
		}
		r.pipe.link.send = func(b []byte) error {
			receipts++
			return report(b)
		}
		blocks := make(chan *downloadBlock, 128)
		var want bytes.Buffer
		for i := range cap(blocks) {
			b := new(downloadBlock)
			b.n = copy(b.data[:], bytes.Repeat([]byte{byte(i)}, 16000))
			want.Write(b.data[:b.n])
			if i == cap(blocks)-1 {
				b.err = io.EOF
			}
			blocks <- b
		}
		start := time.Now()
		err := s.transfer(t.Context(), blocks, make(chan *downloadBlock, cap(blocks)), func(_ uint64, b []byte) error {
			if len(b) > 0 {
				return fmt.Errorf("unexpected TLS fallback")
			}
			return nil
		})
		if err != nil || !bytes.Equal(want.Bytes(), sink.Bytes()) || p.flight != 0 || down.dropped != 0 {
			t.Fatal(err, sink.Len(), p.flight, down.dropped)
		}
		if elapsed := sink.end.Sub(start); elapsed > 300*time.Millisecond || receipts > 260 || packets > 1900 {
			t.Fatal(elapsed, receipts, packets)
		}
	})
}

// A short response can lose all four records and their original copies.
// A warm socket gets one chance to recover without extending the deadline.
func TestDownloadSilentOpening(t *testing.T) {
	state := downloadTLS(t)
	payload := bytes.Repeat([]byte{71}, 3969)
	t.Run("transient", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			shared := downloadPath{expanded: true, base: 300 * time.Millisecond, window: 256, last: time.Now()}
			down := downloadLink{mbps: 50, dropFirst: 8}
			elapsed := runDownload(t, state, [16]byte{44}, &shared, &down, payload)
			if elapsed > 800*time.Millisecond || down.dropped != 8 || shared.flight != 0 {
				t.Fatal(elapsed, down.dropped, shared.flight)
			}
		})
	})
	// Even if two retries also disappear, only the holes should go
	// over TLS. The next response on this stream should still use UDP.
	t.Run("partial", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			shared := downloadPath{expanded: true, base: 300 * time.Millisecond, window: 256, last: start}
			down := downloadLink{mbps: 50, dropFirst: 10}
			var sink downloadSink
			s, r, stop := downloadPeers(t, state, [16]byte{46}, &shared, &down, &sink)
			defer stop()
			blocks := make(chan *downloadBlock, 1)
			first := new(downloadBlock)
			first.n = copy(first.data[:], payload)
			blocks <- first
			tail := []byte("more data")
			time.AfterFunc(1300*time.Millisecond, func() {
				b := &downloadBlock{err: io.EOF}
				b.n = copy(b.data[:], tail)
				blocks <- b
			})
			var filled []uint64
			err := s.transfer(t.Context(), blocks, make(chan *downloadBlock, 1), func(id uint64, data []byte) error {
				if len(data) > 0 {
					filled = append(filled, id)
				}
				_, err := r.Write(append(binary.BigEndian.AppendUint64(nil, id), data...))
				return err
			})
			if err != nil || len(filled) != 2 || filled[0] != 1 || filled[1] != 2 || !bytes.Equal(sink.Bytes(), append(bytes.Clone(payload), tail...)) || shared.flight != 0 {
				t.Fatal(err, filled, sink.Len(), shared.flight)
			}
		})
	})
	// Lose even the early retry. A real request can be waiting for
	// these bytes before it can cause the upstream to send its body.
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("resume-blocked-%v", fail), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				shared := downloadPath{expanded: true, history: true, base: 300 * time.Millisecond, window: 840, last: start}
				down := downloadLink{mbps: 100, dropFirst: 12}
				if fail {
					down.dropFirst = 100000
				}
				var sink downloadSink
				s, r, stop := downloadPeers(t, state, [16]byte{47}, &shared, &down, &sink)
				defer stop()
				blocks := make(chan *downloadBlock, 64)
				first := new(downloadBlock)
				first.n = copy(first.data[:], payload)
				blocks <- first
				body := bytes.Repeat([]byte("subsequent body"), 20000)
				time.AfterFunc(1400*time.Millisecond, func() {
					for data := body; len(data) > 0; {
						b := new(downloadBlock)
						b.n = copy(b.data[:flowwire.MaxPayload-downloadPrefix], data)
						data = data[b.n:]
						if len(data) == 0 {
							b.err = io.EOF
						}
						blocks <- b
					}
				})
				ordered := 0
				err := s.transfer(t.Context(), blocks, make(chan *downloadBlock, 64), func(id uint64, data []byte) error {
					ordered += len(data)
					_, err := r.Write(append(binary.BigEndian.AppendUint64(nil, id), data...))
					return err
				})
				want := len(payload)
				if fail {
					want += len(body)
				}
				if err != nil || ordered != want || !bytes.Equal(sink.Bytes(), append(bytes.Clone(payload), body...)) || shared.flight != 0 || shared.extensions.Load() != 0 || down.dropped > 13 {
					t.Fatal(err, ordered, want, sink.Len(), down.dropped, shared.flight)
				}
			})
		})
	}
	for i, rtt := range []time.Duration{0, 300 * time.Millisecond, 800 * time.Millisecond} {
		t.Run("blocked-"+rtt.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				tx, err := newDatagram(state, [16]byte{45, byte(i)}, true)
				if err != nil {
					t.Fatal(err)
				}
				count := 0
				tx.send = func([]byte) error { count++; return nil }
				shared := downloadPath{expanded: true, base: rtt, window: 256, last: start}
				s := newDownloadSender(downloadPipe{1, tx}, &shared)
				s.activate()
				b := &downloadBlock{err: io.EOF}
				b.n = copy(b.data[:], payload)
				blocks := make(chan *downloadBlock, 1)
				blocks <- b
				var got bytes.Buffer
				err = s.transfer(t.Context(), blocks, nil, func(_ uint64, data []byte) error { _, err := got.Write(data); return err })
				want := 8
				if rtt == 300*time.Millisecond {
					want = 12
				}
				if err != nil || !bytes.Equal(got.Bytes(), payload) || time.Since(start) != time.Second || count != want || shared.flight != 0 {
					t.Fatal(err, got.Len(), time.Since(start), count, shared.flight)
				}
			})
		})
	}
}

// Replay an observed warm allowance on a 300 ms path. Shift the loss
// across coding boundaries so one fortunate alignment cannot pass.
func TestDownloadThroughput(t *testing.T) {
	state := downloadTLS(t)
	body := bytes.Repeat([]byte("abcdefgh"), 500000)
	for i, c := range []struct {
		rate, offset, lost int
		limit              time.Duration
	}{
		{100, 0, 0, 950 * time.Millisecond},
		{100, 63, 8, 1150 * time.Millisecond},
		{100, 63, 20, 2100 * time.Millisecond},
		{50, 0, 0, 1150 * time.Millisecond},
		{50, 110, 8, 1250 * time.Millisecond},
		{50, 157, 40, 1700 * time.Millisecond},
	} {
		t.Run(fmt.Sprintf("%dMbps-loss%d", c.rate, c.lost), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := downloadPath{expanded: true, history: true, base: 300 * time.Millisecond, window: 840, last: time.Now()}
				down := downloadLink{mbps: c.rate, lossStart: c.offset, lossCount: c.lost}
				elapsed := runDownload(t, state, [16]byte{82, byte(i)}, &p, &down, body)
				if elapsed > c.limit || down.dropped < c.lost*10 || c.lost == 0 && (down.dropped != 0 || down.bytes > 4400000) || down.bytes > 5500000 || p.flight != 0 || p.extensions.Load() != 0 {
					t.Fatal(elapsed, down.dropped, down.bytes, p.flight, p.extensions.Load())
				}
				t.Logf("delivered=%v dropped=%d wire=%d", elapsed, down.dropped, down.bytes)
			})
		})
	}
}

// The radio's round trip has increased by 50 ms. A fixed increase
// must not ratchet the pacing rate down on each delivery round.
func TestDownloadDelayShift(t *testing.T) {
	state := downloadTLS(t)
	body := bytes.Repeat([]byte("abcdefgh"), 500000)
	synctest.Test(t, func(t *testing.T) {
		p := downloadPath{expanded: true, history: true, window: 100, spacing: 3 * time.Millisecond, base: 250 * time.Millisecond, last: time.Now(), sampled: true}
		for pass, limit := range []time.Duration{5 * time.Second, 2 * time.Second} {
			down := downloadLink{mbps: 100}
			elapsed := runDownload(t, state, [16]byte{87, byte(pass)}, &p, &down, body)
			t.Logf("pass=%d elapsed=%v drops=%d spacing=%v", pass, elapsed, down.dropped, p.spacing)
			if elapsed > limit || down.dropped != 0 || p.flight != 0 || p.base < 300*time.Millisecond {
				t.Fatal("stale path estimate", p.base, p.spacing, elapsed)
			}
		}
	})
}

// Keep capacity constant as the path settles 25 ms above its previous
// minimum. At 75 ms this is enough to cut credit, but less than 32 ms.
// Reuse the session long enough to expose repeated reductions.
func TestDownloadModestDelayShift(t *testing.T) {
	state := downloadTLS(t)
	body := bytes.Repeat([]byte("abcdefgh"), 500000)
	for _, lost := range []int{0, 8} {
		t.Run(fmt.Sprintf("loss%d", lost), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := downloadPath{expanded: true, history: true}
				for pass := range 9 {
					rtt := 100 * time.Millisecond
					down := downloadLink{mbps: 200, lossStart: 63, lossCount: lost}
					if pass < 2 {
						rtt = 75 * time.Millisecond
						down.lossCount = 0
					}
					down.delay = rtt / 2
					elapsed := runDownload(t, state, [16]byte{128, byte(lost), byte(pass)}, &p, &down, body)
					t.Logf("pass=%d RTT=%v body=%.3fms dropped=%d window=%d base=%v",
						pass+1, rtt, elapsed.Seconds()*1000, down.dropped, p.current(), p.base)
					if p.flight != 0 || p.extensions.Load() != 0 || (down.dropped > 0) != (down.lossCount > 0) {
						t.Fatalf("unexpected drops or retained credit: %d %d %d", down.dropped, p.flight, p.extensions.Load())
					}
					if pass >= 3 && elapsed > time.Second || pass == 8 && p.base < rtt {
						t.Errorf("stable delay kept reducing the window: %v, base %v", elapsed, p.base)
					}
				}
			})
		})
	}
}

// A noisy opening on ISIF left a 1,302 microsecond pacing interval.
// Show that the same stream can recover without a new connection,
// while a genuinely limited path keeps its original rate.
func TestDownloadRateRefresh(t *testing.T) {
	state := downloadTLS(t)
	data := bytes.Repeat([]byte("abcdefgh"), 500000)
	for i, rate := range []int{8, 100} {
		t.Run(fmt.Sprintf("%dMbps", rate), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := downloadPath{expanded: true, history: true, window: 250, spacing: 1302 * time.Microsecond, base: 300 * time.Millisecond, last: time.Now(), sampled: true}
				down := downloadLink{mbps: rate}
				elapsed := runDownload(t, state, [16]byte{99, byte(i)}, &p, &down, data)
				t.Logf("elapsed=%v wire=%d drops=%d spacing=%v", elapsed, down.bytes, down.dropped, p.spacing)
				if down.dropped > 0 || down.bytes > 4400000 || rate == 100 && elapsed > 2200*time.Millisecond || rate == 8 && p.spacing < time.Millisecond {
					t.Fatal("rate refresh", elapsed, p.spacing, down.bytes, down.dropped)
				}
			})
		})
	}
}

// A slow opening leaves too little credit for the usual two-batch
// measurement. Recover both within that response and on a reused session.
func TestDownloadNarrowRateRefresh(t *testing.T) {
	state := downloadTLS(t)
	body := bytes.Repeat([]byte("abcdefgh"), 1000000)
	for i, tc := range []struct {
		name              string
		rtt               time.Duration
		warm, rate, after int
		limit             time.Duration
	}{
		{"steady", 75 * time.Millisecond, 0, 2, 0, 36 * time.Second},
		{"midstream", 75 * time.Millisecond, 0, 2, 100, 3500 * time.Millisecond},
		{"next-stream", 75 * time.Millisecond, 2, 100, 0, 2200 * time.Millisecond},
		{"after-loss", 100 * time.Millisecond, 1, 100, 0, 2500 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := downloadPath{expanded: true, history: true}
				if tc.warm > 0 {
					warm := downloadLink{mbps: tc.warm, delay: tc.rtt / 2}
					runDownload(t, state, [16]byte{129, byte(i)}, &p, &warm, body[:1000000])
					if (warm.dropped > 0) != (tc.warm == 1) || p.spacing < 4*time.Millisecond {
						t.Fatal("expected a constrained path", warm.dropped, p.spacing)
					}
				}
				link := downloadLink{mbps: tc.rate, after: tc.after, delay: tc.rtt / 2}
				elapsed := runDownload(t, state, [16]byte{130, byte(i)}, &p, &link, body)
				t.Logf("body=%v wire=%d dropped=%d spacing=%v", elapsed, link.bytes, link.dropped, p.spacing)
				if elapsed > tc.limit || link.dropped != 0 || link.bytes > len(body)*11/10 ||
					p.flight != 0 || p.extensions.Load() != 0 || !p.resume.IsZero() {
					t.Fatal("slow recovery, excess traffic or retained credit")
				}
				if tc.rate == 2 && tc.after == 0 && p.spacing < 4*time.Millisecond {
					t.Fatal("accelerated through a persistent bottleneck")
				}
			})
		})
	}
}

func TestDownloadPartialOpeningBudget(t *testing.T) {
	state := downloadTLS(t)
	synctest.Test(t, func(t *testing.T) {
		var sink downloadSink
		shared := downloadPath{expanded: true, history: true}
		down := downloadLink{mbps: 100}
		sender, receiver, stop := downloadPeers(t, state, [16]byte{100}, &shared, &down, &sink)
		defer stop()
		// Both initial copies and the timed repair of the last record vanish.
		send := sender.pipe.link.send
		sent := 0
		sender.pipe.link.send = func(p []byte) error {
			sent++
			if sent >= 7 {
				return nil
			}
			return send(p)
		}
		data := bytes.Repeat([]byte{42}, 3969)
		block := &downloadBlock{err: io.EOF}
		block.n = copy(block.data[:], data)
		blocks := make(chan *downloadBlock, 1)
		blocks <- block
		start := time.Now()
		err := sender.transfer(t.Context(), blocks, nil, func(id uint64, p []byte) error {
			if len(p) > 0 && id != 4 {
				t.Fatalf("unexpected replay of record %d", id)
			}
			_, err := receiver.Write(append(binary.BigEndian.AppendUint64(nil, id), p...))
			return err
		})
		if err != nil || !bytes.Equal(data, sink.Bytes()) || sent != 9 || shared.flight != 0 || !shared.resume.IsZero() || time.Since(start) > 1200*time.Millisecond {
			t.Fatal(err, sink.Len(), sent, shared.flight, time.Since(start))
		}
	})
}

// Hold the sender at its minimum window by erasing every other
// original. Deliver every repair so a timeout alone cannot end the test.
func TestDownloadSustainedRepairs(t *testing.T) {
	state := downloadTLS(t)
	for _, mode := range []string{"healthy-tls", "slow-tls", "slow-flushes", "lost-probe", "lost-first", "second-burst", "progress", "stale-validation", "second-stall", "slower-udp", "busy", "blocked"} {
		t.Run(mode, func(t *testing.T) { checkFallback(t, state, mode) })
	}
}

func checkFallback(t *testing.T, state *tls.ConnectionState, mode string) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		var sink downloadSink
		shared := downloadPath{expanded: true, history: true}
		start := time.Now()
		const rtt = 75 * time.Millisecond
		validated := start
		if mode == "stale-validation" {
			validated = validated.Add(-sessionIdle)
		}
		shared.validatedAt(validated.Add(-rtt), validated)
		down := downloadLink{mbps: 100, delay: rtt / 2}
		token := [16]byte{101}
		sender, receiver, stop := downloadPeers(t, state, token, &shared, &down, &sink)
		defer stop()
		observer, err := newDatagram(state, token, false)
		if err != nil {
			t.Fatal(err)
		}
		send := sender.pipe.link.send
		lost := map[uint64]int{}
		var fallback bool
		packetsAfterFallback := 0
		persistent := mode == "second-stall" || mode == "slower-udp"
		sender.pipe.link.send = func(p []byte) error {
			v, ok := observer.open(bytes.Clone(p))
			if !ok {
				t.Fatal("bad record")
			}
			id := binary.BigEndian.Uint64(v[streamPrefix:])
			if id&parityBit != 0 {
				return nil
			}
			if fallback {
				packetsAfterFallback++
				if mode == "blocked" && packetsAfterFallback <= 2 {
					down.delay = 120 * time.Millisecond
				} else if mode == "blocked" {
					down.delay = rtt / 2
				}
				if mode == "lost-probe" || mode == "lost-first" && packetsAfterFallback == 1 {
					return nil
				}
				// Isolate a second loss episode after a successful probe.
				if (persistent || mode == "second-burst" || mode == "progress") && packetsAfterFallback == 1 {
					if mode == "slower-udp" {
						down.delay = 3 * rtt
					}
					return send(p)
				}
			}
			if (id <= groupWidth || mode == "second-burst" && id <= 100 || mode == "progress" && id <= 180 || persistent || mode == "healthy-tls") && id%2 == 0 && (lost[id] == 0 || id <= 4 && lost[id] == 1) {
				lost[id]++
				return nil
			}
			return send(p)
		}
		blocks := make(chan *downloadBlock, 24)
		var want bytes.Buffer
		for i := range cap(blocks) {
			b := new(downloadBlock)
			b.n = copy(b.data[:], bytes.Repeat([]byte{byte(i)}, 16000))
			if i == cap(blocks)-1 {
				b.err = io.EOF
			}
			want.Write(b.data[:b.n])
			blocks <- b
		}
		var tlsBytes int
		err = sender.transfer(t.Context(), blocks, make(chan *downloadBlock, cap(blocks)), func(id uint64, p []byte) error {
			tlsBytes += len(p)
			if len(p) > 0 {
				if !fallback && mode == "busy" {
					// A concurrent transfer owns the path during the first two slow writes.
					if c, wait := shared.reserve(time.Now()); c != nil || wait != 0 {
						t.Fatal("no credit for concurrent stream")
					}
					time.AfterFunc(1500*time.Millisecond, func() { shared.abandon(1, false) })
				}
				fallback = true
				if mode == "blocked" {
					// A full ordered write takes longer than the receipt deadline.
					time.Sleep(time.Duration(len(p)) * time.Millisecond / 14)
				} else if mode == "slow-flushes" {
					// Each write takes under 250 ms. Two adjacent writes exceed it.
					time.Sleep(time.Duration(len(p)) * time.Millisecond / 100)
				} else if mode != "healthy-tls" {
					time.Sleep(time.Duration(len(p)) * time.Millisecond / 50)
				}
			}
			_, err := receiver.Write(append(binary.BigEndian.AppendUint64(nil, id), p...))
			return err
		})
		if err != nil || !bytes.Equal(want.Bytes(), sink.Bytes()) || !fallback || shared.flight != 0 || shared.extensions.Load() != 0 {
			t.Fatal(err, sink.Len(), tlsBytes, shared.flight)
		}
		t.Log("elapsed", time.Since(start), "ordered", tlsBytes, "packets", packetsAfterFallback)
		switch mode {
		case "slow-tls", "busy", "blocked", "second-burst", "progress", "lost-first", "slow-flushes":
			if packetsAfterFallback < 2 || tlsBytes >= want.Len()/2 || time.Since(start) > 5*time.Second {
				t.Fatal(packetsAfterFallback, tlsBytes, time.Since(start))
			}
		case "second-stall":
			// Even persistent repair traffic delivers faster than 50 kB/s here.
			if packetsAfterFallback < 2 || tlsBytes >= want.Len()/2 || time.Since(start) > 6*time.Second {
				t.Fatal(packetsAfterFallback, tlsBytes, time.Since(start))
			}
		case "slower-udp":
			if packetsAfterFallback < 2 || tlsBytes < want.Len()/2 {
				t.Fatal(packetsAfterFallback, tlsBytes)
			}
		default:
			wantPackets := 0
			if mode == "lost-probe" {
				wantPackets = 2
			}
			if packetsAfterFallback != wantPackets || tlsBytes < want.Len()*3/4 {
				t.Fatal(packetsAfterFallback, tlsBytes, len(lost))
			}
		}
	})
}

// Start with no capacity estimate on a 75 ms path. A short transfer
// should benefit from early feedback without limiting later downloads.
func TestDownloadShortPath(t *testing.T) {
	state := downloadTLS(t)
	payload := make([]byte, 4000000)
	for _, tc := range []struct{ mbps, first, second int }{
		{5, 2000, 7100}, {20, 640, 1900}, {50, 375, 800}, {100, 300, 430}, {200, 300, 330},
	} {
		t.Run(fmt.Sprint(tc.mbps), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				shared := downloadPath{expanded: true, history: true}
				for i, limit := range []int{tc.first, tc.second} {
					link := downloadLink{mbps: tc.mbps, delay: 75 * time.Millisecond / 2}
					size := []int{1000000, 4000000}[i]
					elapsed := runDownload(t, state, [16]byte{102, byte(tc.mbps), byte(i)}, &shared, &link, payload[:size])
					if elapsed > time.Duration(limit)*time.Millisecond || link.dropped != 0 || link.bytes > size*11/10 {
						t.Fatal(i, elapsed, link.dropped, link.bytes)
					}
				}
			})
		})
	}
}

func TestSlowMixedDownload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := downloadReceiver{local: io.Discard}
		for i := range 9 {
			if i != 0 {
				time.Sleep(500 * time.Millisecond)
			}
			_, err := r.Write(append(binary.BigEndian.AppendUint64(nil, uint64(i+1)), make([]byte, 8192)...))
			if err != nil {
				t.Fatal(err)
			}
		}
		if r.slowFailure() {
			t.Fatal("TLS alone is insufficient")
		}
		r.highest = 1
		if !r.slowFailure() {
			t.Fatal("missed slow mixed response")
		}
		r.orderedBytes = 1000000
		if r.slowFailure() {
			t.Fatal("fast response marked slow")
		}
		r.orderedBytes = 1
		if r.slowFailure() {
			t.Fatal("idle stream marked slow")
		}
	})
}

// The destination can start responding while the UDP socket is being
// validated. The next burst must not depend on seeing record one on UDP.
func TestDownloadAfterTLSPrefix(t *testing.T) {
	state := downloadTLS(t)
	for _, tc := range []struct {
		name                 string
		prefix, mbps, size   int
		lossStart, lossCount int
		limit                time.Duration
	}{
		{"one", 1, 100, 65536, 0, 0, 160 * time.Millisecond},
		{"three", 3, 100, 65536, 0, 0, 160 * time.Millisecond},
		{"four", 4, 100, 1000000, 0, 0, 300 * time.Millisecond},
		{"slow", 4, 5, 65536, 0, 0, 300 * time.Millisecond},
		{"tail", 4, 100, 4096, 4, 1, 160 * time.Millisecond},
		{"silent", 4, 100, 4096, 1, 4, 300 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const rtt = 75 * time.Millisecond
				shared := downloadPath{expanded: true, history: true}
				if tc.name == "silent" {
					shared.base, shared.window, shared.last = rtt, 256, time.Now()
				}
				down := downloadLink{deferActivation: true, mbps: tc.mbps, delay: rtt / 2, lossStart: tc.lossStart, lossCount: tc.lossCount}
				var sink downloadSink
				s, r, stop := downloadPeers(t, state, [16]byte{107, byte(tc.prefix), byte(tc.mbps), byte(tc.lossCount)}, &shared, &down, &sink)
				defer stop()
				blocks := make(chan *downloadBlock, tc.prefix+1+tc.size/16000)
				var want bytes.Buffer
				add := func(n int, last bool) {
					b := new(downloadBlock)
					b.n = copy(b.data[:], bytes.Repeat([]byte{byte(want.Len() / 100)}, n))
					if last {
						b.err = io.EOF
					}
					want.Write(b.data[:b.n])
					blocks <- b
				}
				for range tc.prefix {
					add(700, false)
				}
				var start time.Time
				err := s.transfer(t.Context(), blocks, make(chan *downloadBlock, cap(blocks)), func(id uint64, p []byte) error {
					if id == uint64(tc.prefix) {
						s.activate()
						time.AfterFunc(rtt, func() {
							start = time.Now()
							for remaining := tc.size; remaining > 0; remaining -= 16000 {
								add(min(16000, remaining), remaining <= 16000)
							}
						})
					} else if id > uint64(tc.prefix) && len(p) > 0 {
						return fmt.Errorf("unexpected TLS fallback at %d", id)
					}
					_, err := r.Write(append(binary.BigEndian.AppendUint64(nil, id), p...))
					return err
				})
				if err != nil || !bytes.Equal(want.Bytes(), sink.Bytes()) || start.IsZero() || sink.end.Sub(start) > tc.limit || down.dropped != tc.lossCount || shared.flight != 0 {
					t.Fatal(err, sink.Len(), sink.end.Sub(start), down.dropped, shared.flight)
				}
			})
		})
	}
}

// A 75 ms authenticated challenge is the only timing evidence at startup.
// The initial four records and both copies of each may all disappear.
func TestDownloadColdRetry(t *testing.T) {
	state := downloadTLS(t)
	for _, drop := range []int{8, 12} {
		t.Run(fmt.Sprint(drop), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const rtt = 75 * time.Millisecond
				start := time.Now()
				shared := downloadPath{expanded: true, history: true}
				shared.validatedAt(start.Add(-rtt), start)
				var sink downloadSink
				down := downloadLink{mbps: 100, delay: rtt / 2, dropFirst: drop}
				s, r, stop := downloadPeers(t, state, [16]byte{108, byte(drop)}, &shared, &down, &sink)
				defer stop()
				b := &downloadBlock{err: io.EOF}
				b.n = copy(b.data[:], bytes.Repeat([]byte("abcd"), 1000))
				blocks := make(chan *downloadBlock, 1)
				blocks <- b
				replay := 0
				err := s.transfer(t.Context(), blocks, nil, func(id uint64, p []byte) error {
					replay += len(p)
					_, err := r.Write(append(binary.BigEndian.AppendUint64(nil, id), p...))
					return err
				})
				want := 0
				if drop == 12 {
					want = b.n
				}
				if err != nil || !bytes.Equal(sink.Bytes(), b.data[:b.n]) || replay != want || down.dropped != drop || shared.flight != 0 || shared.base != 0 || time.Since(start) > 250*time.Millisecond {
					t.Fatal(err, down.dropped, replay, shared.flight, shared.base, time.Since(start))
				}
			})
		})
	}
}

func TestDownloadValidationExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := downloadPath{expanded: true, history: true}
		now := time.Now()
		p.validatedAt(now.Add(-75*time.Millisecond), now)
		if p.openingDelay() != 112500*time.Microsecond || p.current() != 0 {
			t.Fatal("incorrect cold retry or window")
		}
		time.Sleep(sessionIdle)
		if p.openingDelay() != 0 {
			t.Fatal("stale validation")
		}
	})
}

// A missing record in the first response burst must not put the
// remaining body onto TLS when later datagrams are still arriving.
func TestDownloadExhaustedStartupGap(t *testing.T) {
	state := downloadTLS(t)
	for _, burst := range []int{2, 10} {
		t.Run(fmt.Sprint(burst), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var sink downloadSink
				shared := downloadPath{expanded: true, history: true}
				down := downloadLink{mbps: 100, delay: 37500 * time.Microsecond}
				token := [16]byte{109}
				s, r, stop := downloadPeers(t, state, token, &shared, &down, &sink)
				defer stop()
				observer, err := newDatagram(state, token, false)
				if err != nil {
					t.Fatal(err)
				}
				send := s.pipe.link.send
				lost := 0
				s.pipe.link.send = func(p []byte) error {
					data, ok := observer.open(bytes.Clone(p))
					if !ok {
						t.Fatal("bad datagram")
					}
					if binary.BigEndian.Uint64(data[streamPrefix:]) == 8 {
						lost++
						return nil
					}
					return send(p)
				}
				var want bytes.Buffer
				blocks := make(chan *downloadBlock, 64)
				var body [64]*downloadBlock
				for i := range cap(blocks) {
					b := new(downloadBlock)
					b.n = copy(b.data[:], bytes.Repeat([]byte{byte(i)}, 15625))
					if i+1 == cap(blocks) {
						b.err = io.EOF
					}
					want.Write(b.data[:b.n])
					body[i] = b
				}
				// A fast source can send beyond record 64 before the same
				// opening gap runs out of repairs.
				for _, b := range body[:burst] {
					blocks <- b
				}
				time.AfterFunc(time.Second, func() {
					for _, b := range body[burst:] {
						blocks <- b
					}
				})
				ordered := 0
				err = s.transfer(t.Context(), blocks, make(chan *downloadBlock, cap(blocks)), func(id uint64, data []byte) error {
					ordered += len(data)
					_, err := r.Write(append(binary.BigEndian.AppendUint64(nil, id), data...))
					return err
				})
				if err != nil || lost != 4 || ordered != downloadPayload || !bytes.Equal(sink.Bytes(), want.Bytes()) || shared.flight != 0 || shared.extensions.Load() != 0 || !shared.resume.IsZero() {
					t.Fatal(err, lost, ordered, sink.Len(), shared.flight, shared.extensions.Load(), shared.resume)
				}
			})
		})
	}
}

// The origin waits for its four-record opening to reach the application
// before sending the body. Lose both copies of record three and its repair.
func TestPartialOpeningBody(t *testing.T) {
	state := downloadTLS(t)
	for _, mode := range []string{"recovered", "outage", "competing", "competing-outage", "lost-check", "stalled-writer"} {
		slow := mode == "lost-check" || mode == "stalled-writer"
		outage := mode == "outage" || mode == "competing-outage"
		other := 0
		if mode == "competing" || mode == "competing-outage" {
			other = 1
		}
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const rtt = 75 * time.Millisecond
				var sink downloadSink
				shared := downloadPath{expanded: true, history: true, flight: other, window: initialWindow, last: time.Now()}
				down := downloadLink{mbps: 100, delay: rtt / 2}
				s, r, stop := downloadPeers(t, state, [16]byte{111}, &shared, &down, &sink)
				defer stop()
				send := s.pipe.link.send
				sent := 0
				s.pipe.link.send = func(p []byte) error {
					sent++
					if sent == 5 || sent == 6 || sent == 9 || outage && sent >= 10 || mode == "lost-check" && sent == 10 {
						return nil
					}
					return send(p)
				}
				first := new(downloadBlock)
				first.n = copy(first.data[:], bytes.Repeat([]byte{7}, 3970))
				blocks := make(chan *downloadBlock, 32)
				blocks <- first
				want := bytes.Clone(first.data[:first.n])
				size := 65536
				if slow {
					size = 400000
				}
				body := bytes.Repeat([]byte{19}, size)
				want = append(want, body...)
				start := time.Now()
				ordered := 0
				err := s.transfer(t.Context(), blocks, make(chan *downloadBlock, cap(blocks)), func(id uint64, p []byte) error {
					ordered += len(p)
					if mode == "stalled-writer" && id == 3 {
						time.Sleep(1200 * time.Millisecond)
					} else if slow {
						time.Sleep(time.Duration(len(p)) * time.Millisecond / 50)
					}
					_, err := r.Write(append(binary.BigEndian.AppendUint64(nil, id), p...))
					if id == 3 {
						time.AfterFunc(rtt*2, func() {
							for data := body; len(data) > 0; {
								b := new(downloadBlock)
								b.n = copy(b.data[:], data[:min(len(data), 16000)])
								data = data[b.n:]
								if len(data) == 0 {
									b.err = io.EOF
								}
								blocks <- b
							}
						})
					}
					return err
				})
				expected := downloadPayload
				if outage {
					expected += len(body)
				}
				if slow {
					t.Log("elapsed", time.Since(start), "TLS bytes", ordered)
					if ordered >= len(body)/2 || time.Since(start) > 3*time.Second {
						t.Fatal("slow fallback stranded the response")
					}
				} else if ordered != expected || time.Since(start) > time.Second {
					t.Fatal(ordered, expected, time.Since(start))
				}
				if err != nil || !bytes.Equal(want, sink.Bytes()) || shared.flight != other || !shared.resume.IsZero() {
					t.Fatal(err, ordered, expected, sink.Len(), sent, shared.flight, shared.resume, time.Since(start))
				}
			})
		})
	}
}

// After four opening records, lose the last full record of a 4 KiB
// response and its repairs. Only one later packet can report the hole.
func TestDownloadShortTailGap(t *testing.T) {
	state := downloadTLS(t)
	synctest.Test(t, func(t *testing.T) {
		shared := downloadPath{expanded: true, history: true}
		var sink downloadSink
		down := downloadLink{mbps: 100, delay: 37500 * time.Microsecond}
		s, r, stop := downloadPeers(t, state, [16]byte{113}, &shared, &down, &sink)
		defer stop()
		observer, err := newDatagram(state, [16]byte{113}, false)
		if err != nil {
			t.Fatal(err)
		}
		send := s.pipe.link.send
		s.pipe.link.send = func(p []byte) error {
			data, ok := observer.open(bytes.Clone(p))
			if !ok {
				t.Fatal("bad datagram")
			}
			if binary.BigEndian.Uint64(data[streamPrefix:]) == 7 {
				return nil
			}
			return send(p)
		}
		blocks := make(chan *downloadBlock, 2)
		b := new(downloadBlock)
		b.n = 4*downloadPayload + 4096
		want := b.data[:b.n]
		for i := range want {
			want[i] = byte(i)
		}
		blocks <- b
		start := time.Now()
		time.AfterFunc(time.Second, func() { blocks <- &downloadBlock{err: io.EOF} })
		ordered := 0
		err = s.transfer(t.Context(), blocks, make(chan *downloadBlock, 2), func(id uint64, p []byte) error {
			ordered += len(p)
			_, err := r.Write(append(binary.BigEndian.AppendUint64(nil, id), p...))
			return err
		})
		t.Log("delivery", sink.end.Sub(start))
		if err != nil || !bytes.Equal(sink.Bytes(), want) || ordered != downloadPayload || sink.end.Sub(start) > 400*time.Millisecond || shared.flight != 0 || !shared.resume.IsZero() {
			t.Fatal(err, sink.Len(), ordered, sink.end.Sub(start), shared.flight, shared.resume)
		}
	})
}

// The UDP receipts prove packets 2..7 arrived, but record 1 is still
// buffered on TLS. Repair record 8 before the prefix drains.
func TestRepairBehindDelayedPrefix(t *testing.T) {
	state := downloadTLS(t)
	synctest.Test(t, func(t *testing.T) {
		shared := downloadPath{expanded: true, history: true}
		var sink downloadSink
		down := downloadLink{mbps: 100, delay: 37500 * time.Microsecond, deferActivation: true, lossStart: 10, lossCount: 1}
		s, r, stop := downloadPeers(t, state, [16]byte{114}, &shared, &down, &sink)
		defer stop()
		blocks := make(chan *downloadBlock, 2)
		blocks <- &downloadBlock{n: 21}
		body := &downloadBlock{n: 7 * downloadPayload, err: io.EOF}
		for i := range body.data[:body.n] {
			body.data[i] = byte(i)
		}
		start := time.Now()
		const delay = 600 * time.Millisecond
		prefixDone := make(chan struct{})
		err := s.transfer(t.Context(), blocks, make(chan *downloadBlock, 2), func(id uint64, p []byte) error {
			wire := append(binary.BigEndian.AppendUint64(nil, id), p...)
			if id == 1 {
				s.activate()
				time.AfterFunc(10*time.Millisecond, func() { blocks <- body })
				time.AfterFunc(delay, func() {
					defer close(prefixDone)
					if _, err := r.Write(wire); err != nil {
						t.Error(err)
					}
				})
				return nil
			}
			if len(p) != 0 {
				return fmt.Errorf("unexpected TLS repair %d", id)
			}
			<-prefixDone // TLS has a single reader, including the FIN.
			_, err := r.Write(wire)
			return err
		})
		if err != nil || down.dropped != 1 || !bytes.Equal(sink.Bytes(), append(make([]byte, 21), body.data[:body.n]...)) || sink.end.Sub(start) != delay || shared.flight != 0 {
			t.Fatal(err, down.dropped, sink.Len(), sink.end.Sub(start), shared.flight)
		}
	})
}

// Consecutive missing records leave no contiguous run for the first
// TLS fill to acknowledge. The later gaps must keep their own deadlines.
func TestDownloadAdjacentGaps(t *testing.T) {
	state := downloadTLS(t)
	synctest.Test(t, func(t *testing.T) {
		var sink downloadSink
		shared := downloadPath{expanded: true, history: true}
		down := downloadLink{mbps: 100, delay: 37500 * time.Microsecond}
		token := [16]byte{121}
		s, r, stop := downloadPeers(t, state, token, &shared, &down, &sink)
		defer stop()
		observer, err := newDatagram(state, token, false)
		if err != nil {
			t.Fatal(err)
		}
		send := s.pipe.link.send
		s.pipe.link.send = func(p []byte) error {
			data, ok := observer.open(bytes.Clone(p))
			if !ok {
				t.Fatal("bad datagram")
			}
			id := binary.BigEndian.Uint64(data[streamPrefix:])
			if id >= 46 && id <= 50 || id&parityBit != 0 {
				return nil
			}
			return send(p)
		}
		var want bytes.Buffer
		blocks := make(chan *downloadBlock, 63)
		for i := range cap(blocks) {
			b := new(downloadBlock)
			b.n = copy(b.data[:], bytes.Repeat([]byte{byte(i)}, 1024))
			if i+1 == cap(blocks) {
				b.err = io.EOF
			}
			blocks <- b
			want.Write(b.data[:b.n])
		}
		start := time.Now()
		tlsBytes := 0
		err = s.transfer(t.Context(), blocks, make(chan *downloadBlock, cap(blocks)), func(id uint64, p []byte) error {
			tlsBytes += len(p)
			_, err := r.Write(append(binary.BigEndian.AppendUint64(nil, id), p...))
			return err
		})
		if err != nil || !bytes.Equal(sink.Bytes(), want.Bytes()) || tlsBytes != 5*1024 || shared.flight != 0 || !shared.resume.IsZero() || sink.end.Sub(start) > 1500*time.Millisecond {
			t.Fatal(err, sink.Len(), tlsBytes, shared.flight, shared.resume, sink.end.Sub(start))
		}
	})
}

// Lose a full flight after the sender has measured the path. When
// receipts resume, repairs must drain faster than four per round trip.
func TestDownloadBurstRecovery(t *testing.T) {
	state := downloadTLS(t)
	for _, tc := range []struct {
		name                          string
		resume, rtt, limit            time.Duration
		mbps, tlsRate, minTLS, maxTLS int
	}{
		{"short", 250 * time.Millisecond, 75 * time.Millisecond, 2 * time.Second, 100, 50, 0, 0},
		// The first window after the outage arrives clean. Old repairs
		// must not force the remaining body onto a much slower writer.
		{"clean-window", 350 * time.Millisecond, 95 * time.Millisecond, 2 * time.Second, 12, 85, 0, 0},
		{"slow-replay", time.Second, 75 * time.Millisecond, 3 * time.Second, 100, 50, 1, 64000},
		{"permanent", time.Hour, 75 * time.Millisecond, 17 * time.Second, 100, 50, 500000, 1000000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var sink downloadSink
				start := time.Now()
				down := downloadLink{mbps: tc.mbps, delay: tc.rtt / 2}
				shared := downloadPath{expanded: true, history: true}
				shared.validatedAt(start.Add(-2*down.delay), start)
				sender, receiver, stop := downloadPeers(t, state, [16]byte{118}, &shared, &down, &sink)
				defer stop()
				send := sender.pipe.link.send
				lost := 0
				sender.pipe.link.send = func(p []byte) error {
					elapsed := time.Since(start)
					if elapsed >= 100*time.Millisecond && elapsed < tc.resume {
						lost++
						return nil
					}
					return send(p)
				}
				var want bytes.Buffer
				blocks := make(chan *downloadBlock, 63)
				for i := range cap(blocks) {
					b := new(downloadBlock)
					b.n = copy(b.data[:], bytes.Repeat([]byte{byte(i)}, min(16000, 1000000-want.Len())))
					if i+1 == cap(blocks) {
						b.err = io.EOF
					}
					want.Write(b.data[:b.n])
					blocks <- b
				}
				tlsBytes := 0
				err := sender.transfer(t.Context(), blocks, make(chan *downloadBlock, cap(blocks)), func(id uint64, p []byte) error {
					tlsBytes += len(p)
					time.Sleep(time.Duration(len(p)) * time.Millisecond / time.Duration(tc.tlsRate))
					_, err := receiver.Write(append(binary.BigEndian.AppendUint64(nil, id), p...))
					return err
				})
				if err != nil || !bytes.Equal(want.Bytes(), sink.Bytes()) || lost <= 64 || shared.flight != 0 || shared.extensions.Load() != 0 || sink.end.Sub(start) > tc.limit {
					t.Fatal(err, sink.Len(), lost, shared.flight, tlsBytes, sink.end.Sub(start))
				}
				if tlsBytes < tc.minTLS || tlsBytes > tc.maxTLS {
					t.Fatal(tlsBytes)
				}
			})
		})
	}
}

// The origin finishes just after the response. A lost final record must
// not deprive unrelated requests of an otherwise proven UDP session.
func TestDownloadTerminalGap(t *testing.T) {
	state := downloadTLS(t)
	synctest.Test(t, func(t *testing.T) {
		shared := downloadPath{expanded: true, history: true}
		var sink downloadSink
		down := downloadLink{mbps: 100, delay: 37500 * time.Microsecond}
		token := [16]byte{119}
		s, r, stop := downloadPeers(t, state, token, &shared, &down, &sink)
		defer stop()
		observer, err := newDatagram(state, token, false)
		if err != nil {
			t.Fatal(err)
		}
		send := s.pipe.link.send
		lost := 0
		s.pipe.link.send = func(p []byte) error {
			data, ok := observer.open(bytes.Clone(p))
			if !ok {
				t.Fatal("bad record")
			}
			if binary.BigEndian.Uint64(data[streamPrefix:]) == 10 {
				lost++
				return nil
			}
			return send(p)
		}
		blocks := make(chan *downloadBlock, 2)
		b := &downloadBlock{n: 9*downloadPayload + 24}
		want := b.data[:b.n]
		for i := range want {
			want[i] = byte(i)
		}
		blocks <- b
		blocks <- &downloadBlock{err: io.EOF}
		start := time.Now()
		ordered := 0
		err = s.transfer(t.Context(), blocks, make(chan *downloadBlock, 2), func(id uint64, p []byte) error {
			ordered += len(p)
			_, err := r.Write(append(binary.BigEndian.AppendUint64(nil, id), p...))
			return err
		})
		if err != nil || !bytes.Equal(sink.Bytes(), want) || shared.flight != 0 || !shared.resume.IsZero() || ordered != 24 || lost != 2 {
			t.Fatal(err, shared.flight, shared.resume, ordered, lost, sink.end.Sub(start))
		}
	})
}

// A few missing body records can hold back hundreds of later receipts.
// Keep the next part of the response on UDP even if all retries vanish.
func TestDownloadBodyGaps(t *testing.T) {
	state := downloadTLS(t)
	for _, tc := range []struct{ gaps, first int }{
		{1, 16}, {3, 16}, {ackBatch, 16},
		// The application pauses after a short flight. Only 13 or 27
		// receipts beyond the missing run can arrive before it resumes.
		{5, 9}, {3, 10},
	} {
		gaps := tc.gaps
		t.Run(fmt.Sprintf("%d-gaps-%d-later", gaps, tc.first*12-90-gaps), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var sink downloadSink
				path := downloadPath{expanded: true, history: true}
				down := downloadLink{mbps: 100, delay: 37500 * time.Microsecond}
				token := [16]byte{120}
				s, r, stop := downloadPeers(t, state, token, &path, &down, &sink)
				defer stop()
				observer, err := newDatagram(state, token, false)
				if err != nil {
					t.Fatal(err)
				}
				send := s.pipe.link.send
				lost := 0
				s.pipe.link.send = func(p []byte) error {
					v, ok := observer.open(bytes.Clone(p))
					if !ok {
						t.Fatal("bad record")
					}
					id := binary.BigEndian.Uint64(v[streamPrefix:])
					if id&parityBit != 0 {
						return nil
					}
					if id >= 91 && id < 91+uint64(gaps) {
						lost++
						return nil
					}
					return send(p)
				}
				start := time.Now()
				blocks := make(chan *downloadBlock, 64)
				var want bytes.Buffer
				var rest []*downloadBlock
				for i := range cap(blocks) {
					b := new(downloadBlock)
					b.n = copy(b.data[:], bytes.Repeat([]byte{byte(i)}, 12*downloadPayload))
					want.Write(b.data[:b.n])
					if i == cap(blocks)-1 {
						b.err = io.EOF
					}
					if i < tc.first {
						blocks <- b
					} else {
						rest = append(rest, b)
					}
				}
				time.AfterFunc(1500*time.Millisecond, func() {
					for _, b := range rest {
						blocks <- b
					}
				})
				ordered := 0
				err = s.transfer(t.Context(), blocks, make(chan *downloadBlock, cap(blocks)), func(id uint64, p []byte) error {
					ordered += len(p)
					time.Sleep(time.Duration(len(p)) * time.Millisecond / 50)
					_, err := r.Write(append(binary.BigEndian.AppendUint64(nil, id), p...))
					return err
				})
				t.Log("elapsed", sink.end.Sub(start), "TLS bytes", ordered, "drops", lost)
				if err != nil || !bytes.Equal(sink.Bytes(), want.Bytes()) || lost < gaps*3 || ordered != gaps*downloadPayload || path.flight != 0 || path.extensions.Load() != 0 || !path.resume.IsZero() || sink.end.Sub(start) > 3*time.Second {
					t.Fatal(err, sink.Len(), path.flight, path.resume)
				}
			})
		})
	}
}

// After an ordered stall, a successful UDP check can be followed by
// six data packets but only one batched ACK. Losing that ACK must not
// strand the remaining download on the slow writer.
func TestRecoveryLosesFirstBatch(t *testing.T) {
	state := downloadTLS(t)
	for _, blackout := range []bool{false, true} {
		t.Run(fmt.Sprintf("blackout-%t", blackout), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				const rtt = 75 * time.Millisecond
				path := downloadPath{expanded: true, history: true}
				path.validatedAt(start.Add(-rtt), start)
				var sink downloadSink
				down := downloadLink{mbps: 100, delay: rtt / 2}
				s, r, stop := downloadPeers(t, state, [16]byte{123}, &path, &down, &sink)
				defer stop()
				packets := 0
				send := s.pipe.link.send
				s.pipe.link.send = func(p []byte) error {
					packets++
					if packets == 1 {
						return io.ErrClosedPipe
					}
					return send(p)
				}
				replies := 0
				ack := r.pipe.link.send
				r.pipe.link.send = func(p []byte) error {
					replies++
					if replies == 2 || blackout && replies > 2 {
						return nil
					}
					return ack(p)
				}
				blocks := make(chan *downloadBlock, 80)
				var want bytes.Buffer
				for i := range 72 {
					b := new(downloadBlock)
					// Force the check beyond the eight individually acknowledged IDs.
					size := 16000
					if i < 10 {
						size = 1600
					}
					b.n = copy(b.data[:], bytes.Repeat([]byte{byte(i)}, size))
					want.Write(b.data[:b.n])
					if i == 71 {
						b.err = io.EOF
					}
					blocks <- b
				}
				ordered := 0
				err := s.transfer(t.Context(), blocks, make(chan *downloadBlock, cap(blocks)), func(id uint64, p []byte) error {
					ordered += len(p)
					time.Sleep(time.Duration(len(p)) * time.Millisecond / 50)
					_, err := r.Write(append(binary.BigEndian.AppendUint64(nil, id), p...))
					return err
				})
				elapsed := sink.end.Sub(start)
				t.Log("packets", packets, "replies", replies, "ordered bytes", ordered, "elapsed", elapsed)
				if err != nil || !bytes.Equal(sink.Bytes(), want.Bytes()) || path.flight != 0 || path.extensions.Load() != 0 || replies < 2 {
					t.Fatal("incomplete recovery", err, sink.Len(), path.flight)
				}
				if blackout {
					if packets > 9 || ordered < 900000 || elapsed > 22*time.Second {
						t.Fatal("unbounded retry or missing fallback")
					}
				} else if ordered > 64000 || elapsed > 3*time.Second {
					t.Fatal("lost one batch and stayed on TLS")
				}
			})
		})
	}
}
