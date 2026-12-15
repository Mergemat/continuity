package relay

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"
)

type recordSink struct {
	io.Writer
	deadline func(time.Time) error
}

func (s recordSink) SetWriteDeadline(d time.Time) error {
	if s.deadline != nil {
		return s.deadline(d)
	}
	return nil
}

func TestUDPRecords(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var wire bytes.Buffer
		var deadlines []time.Duration
		w := recordWriter{stream: recordSink{&wire, func(d time.Time) error {
			var wait time.Duration
			if !d.IsZero() {
				wait = time.Until(d)
			}
			deadlines = append(deadlines, wait)
			return nil
		}}}
		small := append(udpHeader(nil, testTarget), 42)
		v6 := netip.MustParseAddrPort("[2606:4700:4700::1111]:443")
		large := append(udpHeader(nil, v6), bytes.Repeat([]byte{123}, maxPayload)...)
		if w.send(small) != nil || w.control(1, time.Second) != nil || w.send(large) != nil || w.control(0, 150*time.Millisecond) != nil {
			t.Fatal("write failed")
		}
		if w.send(small) != io.ErrClosedPipe {
			t.Fatal("accepted data after release")
		}
		want := []time.Duration{3 * time.Second, 0, time.Second, 0, 3 * time.Second, 0, 150 * time.Millisecond, 0}
		if !slices.Equal(deadlines, want) {
			t.Fatal("deadlines", deadlines)
		}
		if !bytes.HasPrefix(wire.Bytes(), []byte{2, 0, 11}) {
			t.Fatal("wrong framing")
		}
		r := iotest.OneByteReader(&wire)
		var buf [maxPacket]byte
		for i, packet := range [][]byte{small, nil, large, nil} {
			kind, p, err := readRecord(r, buf[:])
			if err != nil || kind != []byte{2, 1, 2, 0}[i] || !bytes.Equal(p, packet) || p != nil && &p[0] != &buf[0] {
				t.Fatalf("record %d: kind=%d length=%d err=%v", i, kind, len(p), err)
			}
		}
		if _, _, err := readRecord(r, buf[:]); err != io.EOF {
			t.Fatal(err)
		}
	})
}

func TestUDPRecordInvalid(t *testing.T) {
	var buf [maxPacket]byte
	for _, n := range []uint16{0, 10, maxPacket + 1, 65535} {
		r := bytes.NewReader(append(binary.BigEndian.AppendUint16([]byte{2}, n), 7))
		if _, _, err := readRecord(r, buf[:]); err != errUDPRecord || r.Len() != 1 {
			t.Fatal("read past invalid length", n)
		}
	}
	packet := append(udpHeader(nil, testTarget), 42)
	frame := append([]byte{2, 0, 11}, packet...)
	for i := 1; i < len(frame); i++ {
		if _, p, err := readRecord(bytes.NewReader(frame[:i]), buf[:]); err != io.ErrUnexpectedEOF || p != nil {
			t.Fatal("truncation", i, err)
		}
	}
	for _, n := range []int{0, 1, 10} {
		if _, _, err := readRecord(bytes.NewReader(frame), buf[:n]); err != io.ErrShortBuffer {
			t.Fatal("short buffer", n, err)
		}
	}
	var wire bytes.Buffer
	w := recordWriter{stream: recordSink{Writer: &wire}}
	if w.control(2, time.Second) == nil || w.send(packet[:10]) == nil || w.send(make([]byte, maxPacket+1)) == nil {
		t.Fatal("invalid output accepted")
	}
	for _, kind := range []byte{3, 9, 255} {
		if _, _, err := readRecord(bytes.NewReader([]byte{kind}), buf[:]); err != errUDPRecord {
			t.Fatal("unknown kind", kind)
		}
	}
	for i := range 3 {
		b := bytes.Clone(frame)
		b[i+3] = 1
		if _, _, err := readRecord(bytes.NewReader(b), buf[:]); err != errUDPRecord || w.send(b[3:]) == nil {
			t.Fatal("nonzero reserved/fragment field", i)
		}
	}
	if wire.Len() != 0 {
		t.Fatal("wrote invalid record")
	}
}

type recordWriteFunc func([]byte) (int, error)

func (f recordWriteFunc) Write(b []byte) (int, error) { return f(b) }

func TestUDPRecordWriteErrors(t *testing.T) {
	packet := append(udpHeader(nil, testTarget), 42)
	for _, tc := range []struct {
		name            string
		n, failDeadline int
		writeErr, want  error
	}{
		{"short", 4, 0, nil, io.ErrShortWrite},
		{"partial", 4, 0, io.ErrClosedPipe, io.ErrClosedPipe},
		{"full", 14, 0, io.ErrClosedPipe, io.ErrClosedPipe},
		{"deadline", 14, 1, nil, io.ErrClosedPipe},
		{"clear", 14, 2, nil, io.ErrClosedPipe},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writes, sets := 0, 0
			w := recordWriter{stream: recordSink{
				Writer: recordWriteFunc(func([]byte) (int, error) {
					writes++
					return tc.n, tc.writeErr
				}),
				deadline: func(time.Time) error {
					sets++
					if sets == tc.failDeadline {
						return io.ErrClosedPipe
					}
					return nil
				},
			}}
			if err := w.send(packet); err != tc.want {
				t.Fatal(err)
			}
			wantWrites := 1
			if tc.failDeadline == 1 {
				wantWrites = 0
			}
			calls := sets
			if w.send(packet) == nil || w.control(1, time.Second) == nil || writes != wantWrites || sets != calls {
				t.Fatal("reused failed stream")
			}
		})
	}
}

func TestUDPRecordConcurrent(t *testing.T) {
	var wire bytes.Buffer
	w := recordWriter{stream: recordSink{Writer: &wire}}
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			if w.send(append(udpHeader(nil, testTarget), byte(i))) != nil || w.control(1, time.Second) != nil {
				t.Error("concurrent write failed")
			}
		})
	}
	wg.Wait()
	var seen [32]bool
	var buf [maxPacket]byte
	probes := 0
	for wire.Len() > 0 {
		kind, p, err := readRecord(&wire, buf[:])
		if err != nil {
			t.Fatal(err)
		}
		if kind == 1 {
			probes++
			continue
		}
		if len(p) != 11 || p[10] >= 32 || seen[p[10]] {
			t.Fatal("invalid or duplicate data")
		}
		seen[p[10]] = true
	}
	if slices.Contains(seen[:], false) || probes != 32 {
		t.Fatal("lost data or control")
	}
}

func TestUDPRecordShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, p := io.Pipe()
		w := recordWriter{stream: recordSink{Writer: p}}
		done := make(chan error, 1)
		go func() { done <- w.send(append(udpHeader(nil, testTarget), 42)) }()
		synctest.Wait()
		if w.control(0, time.Millisecond) != io.ErrClosedPipe || w.control(1, time.Second) != io.ErrClosedPipe {
			t.Fatal("release waited or wrote into blocked data")
		}
		r.Close()
		if <-done != io.ErrClosedPipe {
			t.Fatal("missing write failure")
		}
	})
}

func TestUDPRecordAllocs(t *testing.T) {
	var wire bytes.Buffer
	var buf [maxPacket]byte
	w := recordWriter{stream: recordSink{Writer: &wire}}
	p := append(udpHeader(nil, testTarget), 42)
	if n := testing.AllocsPerRun(100, func() {
		wire.Reset()
		if err := w.send(p); err != nil {
			t.Fatal(err)
		}
		if kind, b, err := readRecord(&wire, buf[:]); err != nil || kind != 2 || !bytes.Equal(b, p) {
			t.Fatal("round trip failed")
		}
	}); n != 0 {
		t.Fatal("allocations per round trip", n)
	}
}
