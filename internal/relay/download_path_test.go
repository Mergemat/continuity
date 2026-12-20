package relay

import (
	"io"
	"testing"
	"time"
)

func TestDownloadSharedBudget(t *testing.T) {
	var path downloadPath
	now := time.Now()
	for i := 0; i < initialWindow; i++ {
		if ch, d := path.reserve(now); ch != nil || d != 0 {
			t.Fatalf("cold grant %d blocked", i)
		}
	}
	blocked, d := path.reserve(now)
	if blocked == nil || d != 0 {
		t.Fatal("another stream bypassed aggregate limit")
	}
	path.delivered(300*time.Millisecond, false)
	select {
	case <-blocked:
	default:
		t.Fatal("ACK did not release waiting sender")
	}
	for range initialWindow - 1 {
		path.delivered(300*time.Millisecond, false)
	}
	if path.current() != 2*initialWindow || path.flight != 0 {
		t.Fatal("lost capacity across streams")
	}
	now = now.Add(time.Second)
	for i := 0; i < 8; i++ {
		if ch, d := path.reserve(now); ch != nil || d != 0 {
			t.Fatalf("warm grant %d blocked", i)
		}
	}
	if ch, d := path.reserve(now); ch != nil || d <= 0 {
		t.Fatal("sent whole warm window as a single burst")
	}
	path.abandon(8, false)
	if path.flight != 0 || path.current() != 2*initialWindow {
		t.Fatal("cancellation leaked credit or reset path")
	}
	for range 2 * initialWindow {
		now = now.Add(time.Second)
		if ch, d := path.reserve(now); ch != nil || d != 0 {
			t.Fatal("pacing did not expire")
		}
		path.delivered(600*time.Millisecond, false)
	}
	if path.current() >= 2*initialWindow {
		t.Fatal("sustained queue delay did not reduce window")
	}
	path.reserve(now.Add(sessionIdle))
	if path.current() != initialWindow || path.base != 0 {
		t.Fatal("used stale path after idle")
	}
	path.abandon(1, true)
	if path.flight != 0 {
		t.Fatal("fallback leaked credit")
	}
}

func TestDownloadFullBudgetDoesNotBlockPeer(t *testing.T) {
	path := &downloadPath{window: initialWindow, flight: initialWindow}
	s := newDownloadSender(downloadPipe{id: 1}, path)
	s.activate()
	blocks := make(chan *downloadBlock, 1)
	block := &downloadBlock{n: 1, err: io.EOF}
	block.data[0] = 123
	blocks <- block
	calls := 0
	err := s.transfer(t.Context(), blocks, nil, func(id uint64, p []byte) error {
		calls++
		if id != uint64(calls) || calls == 1 && (len(p) != 1 || p[0] != 123) || calls == 2 && len(p) != 0 {
			t.Fatal("invalid TLS record")
		}
		return nil
	})
	if err != nil || calls != 2 || path.flight != initialWindow {
		t.Fatal("other stream lost credit", err)
	}
}
