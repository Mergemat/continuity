package session

import (
	"bytes"
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestHistoryBounds(t *testing.T) {
	for _, tc := range []struct {
		name       string
		size, keep int
	}{
		{"records", 11, historyRecords}, {"bytes", maxRecord, historyBytes / maxRecord},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var h history
			defer h.close()
			buf := make([]byte, tc.size)
			for i := 0; i < tc.keep+3; i++ {
				buf[0] = byte(i)
				h.add(buf)
			}
			if h.held > historyBytes || len(h.tail) != tc.keep {
				t.Fatalf("unexpected retained data %d, %d records", h.held, len(h.tail))
			}
			if _, ok := h.after(2); ok {
				t.Fatal("lost prefix reported recoverable")
			}
			if _, ok := h.after(h.sent + 1); ok {
				t.Fatal("accepted future receipt")
			}
			pending, ok := h.after(3)
			if !ok || len(pending) != tc.keep || pending[0][0] != 3 {
				t.Fatal("incorrect retained range")
			}
			if _, ok := h.after(h.sent - 1); !ok {
				t.Fatal("valid partial receipt rejected")
			}
			if _, ok := h.after(3); ok {
				t.Fatal("accepted regressing receipt")
			}
			if pending, ok := h.after(h.sent); !ok || len(pending) != 0 || h.held != 0 {
				t.Fatal("fully acknowledged records retained")
			}
		})
	}
}

func TestHistoryIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var h history
		h.add([]byte("first"))
		time.Sleep(historyIdle - time.Second)
		h.add([]byte("second"))
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if b, ok := h.after(1); !ok || len(b) != 1 || !bytes.Equal(b[0], []byte("second")) {
			t.Fatal("latest record expired early")
		}
		time.Sleep(historyIdle)
		synctest.Wait()
		if h.tail != nil || h.held != 0 || h.expiry != nil {
			t.Fatal("idle data retained")
		}
		if _, ok := h.after(1); ok {
			t.Fatal("expired data recoverable")
		}
		if _, ok := h.after(2); !ok {
			t.Fatal("confirmed data required resending")
		}
		h.add([]byte("third"))
		h.close()
		if _, ok := h.after(3); ok {
			t.Fatal("closed history available")
		}
	})
}

func TestBindingIsExclusive(t *testing.T) {
	s := New(t.Context(), nil)
	defer s.Close()
	if s.Bind(1) != nil {
		t.Fatal("accepted impossible receipt")
	}
	b := s.Bind(0)
	if b == nil || s.Bind(0) != nil {
		t.Fatal("unexpected binding ownership")
	}
	b.Release()
	b = s.Bind(0)
	if b == nil {
		t.Fatal("failed to replace released link")
	}
	b.Release()
}

func TestProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := New(t.Context(), nil)
		defer s.Close()
		s.mu.Lock()
		f := s.attach(1, false)
		s.mu.Unlock()
		defer s.detach(f)
		p := newProgress(100 * time.Millisecond)
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		go p.watch(ctx, s, stop)
		p.sent(s)
		s.received.Add(1)
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(s.out) != 0 || ctx.Err() != nil {
			t.Fatal("healthy idle flow triggered probe")
		}
		p.sent(s)
		time.Sleep(p.delay / 2)
		p.sent(s)
		time.Sleep(p.delay/2 + time.Millisecond)
		synctest.Wait()
		if len(s.out) != 1 || (<-s.out).kind != ping {
			t.Fatal("lost path missed its deadline")
		}
		s.received.Add(1)
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(s.out) != 0 || ctx.Err() != nil {
			t.Fatal("healthy response triggered more checks")
		}
		p.sent(s)
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if ctx.Err() == nil {
			t.Fatal("silent path remained connected")
		}
	})
}
