package relay

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"net/http"
	"testing"

	"github.com/Mergemat/continuity/internal/flowwire"
)

func TestDownloadParity(t *testing.T) {
	rng := rand.New(rand.NewPCG(19, 84))
	for trial := range 192 {
		var w parityWindow
		group := parityGroup{start: 1}
		var records [groupWidth][]byte
		for i := range groupWidth {
			n := 1 + rng.IntN(downloadPayload)
			if i == 0 {
				n = 1
			}
			if i == 1 {
				n = downloadPayload
			}
			data := make([]byte, n)
			for j := range data {
				data[j] = byte(rng.Uint32())
			}
			group.add(data)
			records[i] = append(binary.BigEndian.AppendUint64(nil, group.start+uint64(i)), data...)
		}
		missing := trial % (parityCount + 1)
		var packets [][]byte
		need := map[int]bool{}
		for pos, col := range rng.Perm(groupWidth) {
			if pos < missing {
				need[col] = true
			} else {
				packets = append(packets, records[col])
			}
		}
		for _, row := range rng.Perm(parityCount)[:missing] {
			packets = append(packets, group.packet(row))
		}
		rng.Shuffle(len(packets), func(i, j int) { packets[i], packets[j] = packets[j], packets[i] })
		for i, p := range packets {
			for range 2 {
				if err := w.recover(bytes.Clone(p), func(b []byte) error {
					col := int(binary.BigEndian.Uint64(b) - group.start)
					if i != len(packets)-1 || !need[col] || !bytes.Equal(b, records[col]) {
						t.Fatalf("trial %d incorrect recovery %d", trial, col)
					}
					delete(need, col)
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
		}
		if len(need) > 0 {
			t.Fatal("missing recoveries", need)
		}
	}
}

func TestDownloadParityBounds(t *testing.T) {
	var w parityWindow
	for _, id := range []uint64{parityBit | 7, parityBit | (3 << 3) | 2, groupWidth} {
		b := make([]byte, downloadPrefix+symbolSize)
		binary.BigEndian.PutUint64(b, id)
		if w.recover(b, nil) != flowwire.ErrRecord {
			t.Fatal("malformed record accepted")
		}
	}
}

// The gateway sends a full protected block. Drop eight consecutive data
// packets and withhold all feedback. Delivery must finish without a retry.
func TestDownloadParityBurst(t *testing.T) {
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
	defer res.Body.Close()
	tx, err := newDatagram(res.TLS, [16]byte{7}, true)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := newDatagram(res.TLS, [16]byte{7}, false)
	if err != nil {
		t.Fatal(err)
	}
	var got, want bytes.Buffer
	r := downloadReceiver{local: &got, pipe: &downloadPipe{1, rx}, delivered: 0}
	rx.send = func([]byte) error { return nil }
	wireCount := 0
	tx.send = func(wire []byte) error {
		wireCount++
		if wireCount >= 9 && wireCount < 9+parityCount {
			return nil
		}
		data, ok := rx.open(bytes.Clone(wire))
		if !ok || binary.BigEndian.Uint64(data) != 1 {
			t.Fatal("bad datagram")
		}
		return r.receive(data[streamPrefix:])
	}
	flight := downloadFlight{path: new(downloadPath), link: &downloadPipe{1, tx}, slots: make([]downloadSegment, downloadWindow), base: 1, next: 1}
	flight.path.lossy.Store(true)
	for i := range groupWidth {
		payload := bytes.Repeat([]byte{byte(i)}, downloadPayload-i)
		want.Write(payload)
		if err := flight.push(payload); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(got.Bytes(), want.Bytes()) || wireCount != groupWidth+parityCount || r.buffered != 0 {
		t.Fatal("burst recovery failed", got.Len(), wireCount, r.buffered)
	}
}

func TestDownloadShortenedBlock(t *testing.T) {
	for size := 1; size < groupWidth; size++ {
		var w parityWindow
		group := parityGroup{start: groupWidth + 1}
		var restored [][]byte
		receive := func(b []byte) error { restored = append(restored, b); return nil }
		missing := (size + 3) / 4
		for i := range size {
			group.add([]byte{byte(i + 1)})
		}
		for row := range missing {
			if err := w.recover(group.packet(row), receive); err != nil {
				t.Fatal(err)
			}
		}
		for i := missing; i < size; i++ {
			p := binary.BigEndian.AppendUint64(nil, group.start+uint64(i))
			if err := w.recover(append(p, byte(i+1)), receive); err != nil {
				t.Fatal(err)
			}
		}
		if len(restored) != missing {
			t.Fatal(size, len(restored))
		}
		for i, b := range restored {
			if binary.BigEndian.Uint64(b) != group.start+uint64(i) || len(b) != 9 || b[8] != byte(i+1) {
				t.Fatal("bad short block", size, i)
			}
		}
	}
}
