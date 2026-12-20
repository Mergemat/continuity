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
			if !ok || pending != tc.keep || h.replay(pending, nil)[0] != 3 {
				t.Fatal("incorrect retained range")
			}
			if _, ok := h.after(h.sent - 1); !ok {
				t.Fatal("valid partial receipt rejected")
			}
			if _, ok := h.after(3); ok {
				t.Fatal("accepted regressing receipt")
			}
			if pending, ok := h.after(h.sent); !ok || pending != 0 || h.held != 0 {
				t.Fatal("fully acknowledged records retained")
			}
		})
	}
}

func TestHistoryIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var h history
		h.add([]byte("first"))
		time.Sleep(historyLifetime - time.Second)
		h.add([]byte("second"))
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if _, ok := h.after(0); ok {
			t.Fatal("a second write prolonged the first record")
		}
		if b, ok := h.after(1); !ok || b != 1 || !bytes.Equal(h.replay(b, nil), []byte("second")) {
			t.Fatal("latest record expired early")
		}
		time.Sleep(historyLifetime)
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

func TestHistoryTrickleAndEviction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var h history
		defer h.close()
		for i := range 60 {
			h.add([]byte{byte(i + 1)})
			h.mu.Lock()
			held := h.held
			h.mu.Unlock()
			if held > 15 {
				t.Fatal("old data retained while a flow remained active")
			}
			time.Sleep(time.Second)
		}
		synctest.Wait()
		h.mu.Lock()
		held, size := h.held, len(h.tail)
		h.mu.Unlock()
		if held != 14 || size != 14 {
			t.Fatalf("held %d bytes", held)
		}
		h.mu.Lock()
		b := h.tail[0].data
		h.mu.Unlock()
		pending, ok := h.after(46)
		if !ok || pending != 14 {
			t.Fatal("recent tail unavailable")
		}
		if copy := h.replay(pending, nil); !bytes.Equal(copy, []byte{47}) {
			t.Fatal("wrong prefix")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		h.mu.Lock()
		cleared := b[0] == 0
		h.mu.Unlock()
		if !cleared || h.replay(pending, nil) != nil {
			t.Fatal("expired record still available during replay")
		}
		confirmed := h.tail[0].data
		if _, ok := h.after(48); !ok || confirmed[0] != 0 {
			t.Fatal("receipt did not clear data")
		}
		last := h.tail[len(h.tail)-1].data
		h.close()
		if last[0] != 0 || h.held != 0 {
			t.Fatal("uncleared history after shutdown")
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
		p.arm(s)
		s.received.Add(1)
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(s.out) != 0 || ctx.Err() != nil {
			t.Fatal("healthy idle flow triggered probe")
		}
		p.arm(s)
		time.Sleep(p.delay / 2)
		p.arm(s)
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
		p.arm(s)
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if ctx.Err() == nil {
			t.Fatal("silent path remained connected")
		}
	})
}

// An interrupted download should trigger a single check. Short idle
// responses and the reply to that check never start a background timer.
func TestProgressAfterDownload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := New(t.Context(), nil)
		defer s.Close()
		s.mu.Lock()
		f := s.attach(1, false)
		s.mu.Unlock()
		defer s.detach(f)
		p := newProgress(350 * time.Millisecond)
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		go p.watch(ctx, s, stop)
		receive := func(n int) {
			s.received.Add(1)
			p.download(s, n)
		}
		for range 3 {
			receive(1000)
			time.Sleep(5 * time.Second)
		}
		synctest.Wait()
		if len(s.out) != 0 || ctx.Err() != nil {
			t.Fatal("an occasional small response triggered checks")
		}
		for range 20 {
			receive(12000)
			time.Sleep(150 * time.Millisecond)
			if len(s.out) != 0 {
				t.Fatal("a flowing download triggered a check")
			}
		}
		time.Sleep(p.delay)
		synctest.Wait()
		if len(s.out) != 1 || (<-s.out).kind != ping {
			t.Fatal("missed a paused download")
		}
		receive(0)
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(s.out) != 0 || ctx.Err() != nil {
			t.Fatal("check triggered another check")
		}
	})
}
