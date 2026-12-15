package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"
)

func TestPartialFrame(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := httptest.NewRecorder()
		w := &partialWriter{ResponseWriter: rec, proto: 3, ctx: t.Context(), interval: 250 * time.Millisecond}
		var want bytes.Buffer
		send := func(payload int, delay time.Duration) {
			t.Helper()
			b := bytes.Repeat([]byte{0x41}, payload+4)
			binary.BigEndian.PutUint32(b, uint32(payload))
			start := time.Now()
			if n, e := w.Write(b); n != len(b) || e != nil {
				t.Fatal(n, e)
			}
			if elapsed := time.Since(start); elapsed != delay {
				t.Fatal("delay", elapsed)
			}
			want.Write(b)
		}
		for range 8 {
			send(32<<10, 0)
		}
		// A write that is not a complete frame must pass through untouched.
		bad := bytes.Repeat([]byte{0xff}, 256)
		start := time.Now()
		if n, err := w.Write(bad); n != len(bad) || err != nil || time.Since(start) != 0 {
			t.Fatal("invalid frame intercepted", n, err)
		}
		want.Write(bad)
		send(0, 0)
		send(64, 0)
		send(8192, 9*time.Second)
		send(8192, 0)
		if !bytes.Equal(rec.Body.Bytes(), want.Bytes()) || !rec.Flushed {
			t.Fatal("corrupt delayed response")
		}
	})
}

func TestPartialFrameCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		rec := httptest.NewRecorder()
		w := &partialWriter{ResponseWriter: rec, proto: 2, ctx: ctx, interval: 250 * time.Millisecond, sent: 256 << 10}
		data := make([]byte, 1028)
		binary.BigEndian.PutUint32(data, 1024)
		start := time.Now()
		time.AfterFunc(1100*time.Millisecond, cancel)
		n, err := w.Write(data)
		if !errors.Is(err, context.Canceled) || n != 5 || rec.Body.Len() != 5 || time.Since(start) != 1100*time.Millisecond {
			t.Fatal(n, err, time.Since(start))
		}
	})
}

func TestRepeatedBoundaries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := httptest.NewRecorder()
		// Resume 16 KiB beyond the previous boundary. A whole frame may
		// straddle the next one. It must finish before the following fault.
		w := partialWriter{ResponseWriter: rec, ctx: t.Context(), proto: 3, interval: 250 * time.Millisecond, repeat: true, sent: 16 << 10}
		b := make([]byte, 4+(32<<10))
		binary.BigEndian.PutUint32(b, 32<<10)
		for i := 1; i <= 17; i++ {
			start := time.Now()
			n, err := w.Write(b)
			var want time.Duration
			if i == 9 || i == 17 {
				want = 9 * time.Second
			}
			if n != len(b) || err != nil || time.Since(start) != want {
				t.Fatal("wrong injection", i, n, err, time.Since(start))
			}
		}
		if !bytes.Equal(rec.Body.Bytes(), bytes.Repeat(b, 17)) {
			t.Fatal("wrong repeated frame bytes")
		}
	})
}
