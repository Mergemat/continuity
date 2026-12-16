package exchange

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func testReplayPath() *replayPath {
	return &replayPath{new(byte), func() (uint64, time.Duration, time.Duration) {
		return 4 * flowCredit, 250 * time.Millisecond, 250 * time.Millisecond
	}}
}

func TestQUICReplayEvidence(t *testing.T) {
	for _, name := range []string{"good", "slow", "short", "queue", "different", "missing", "saturated", "small", "startup", "room", "old", "unverified"} {
		t.Run(name, func(t *testing.T) {
			now := time.Now()
			pool := new(ReplayBudget)
			pool.SetLimit(8)
			sample := testReplayPath()
			path := WithReplayPath(t.Context(), sample.sample).Value(replayPathKey{}).(*replayPath)
			f := flowBuffer{base: flowCredit, end: 2 * flowCredit, pages: make([][]byte, flowCredit/pageSize), sender: path.token, lastCredit: now.Add(-40 * time.Millisecond)}
			pos := f.base + ackStep
			switch name {
			case "slow":
				path.sample = func() (uint64, time.Duration, time.Duration) {
					return flowCredit, 250 * time.Millisecond, 250 * time.Millisecond
				}
			case "short":
				path.sample = func() (uint64, time.Duration, time.Duration) {
					return 2 * flowCredit, 90 * time.Millisecond, 90 * time.Millisecond
				}
			case "queue":
				path.sample = func() (uint64, time.Duration, time.Duration) {
					return 2 * flowCredit, 250 * time.Millisecond, 290 * time.Millisecond
				}
			case "different":
				path = testReplayPath()
			case "missing":
				path = nil
			case "saturated":
				pool.SetLimit(0)
			case "small":
				pos = f.base + pageSize
			case "startup":
				f.base = 0
				f.end = flowCredit
				pos = ackStep
			case "room":
				f.end--
			case "old":
				f.lastCredit = now.Add(-time.Second)
			case "unverified":
				f.sender = nil
			}
			got := f.growQUIC(pool, pos, now, path)
			if got != (name == "good") || pool.used.Load() != f.loans() {
				t.Fatalf("grew=%t used=%d loans=%d", got, pool.used.Load(), f.loans())
			}
		})
	}
}

func TestQUICReplayRemapAndRelease(t *testing.T) {
	p := new(ReplayBudget)
	p.SetLimit(8)
	s := replaySession(t, p, 11)
	f := s.flow
	path := testReplayPath()
	f.sender = path.token
	f.base = flowCredit + 17
	f.end = f.base
	now := time.Now()
	f.lastCredit = now
	// A full ring wrapping in the middle of a page must retain every
	// undelivered byte through four successive remaps.
	body := make([]byte, 6*flowCredit)
	for i := range body {
		body[i] = byte(i*7 + i/pageSize)
	}
	for goal := 1; goal <= 5; goal++ {
		f.append(body[f.end : f.base+uint64(len(f.pages)*pageSize)])
		now = now.Add(40 * time.Millisecond)
		pos := f.base + ackStep + 3
		s.replayCredit(pos, now, path)
		f.base = pos
		have := make([]byte, f.end-pos)
		if n := f.readAt(have, pos); n != len(have) || !bytes.Equal(have, body[pos:f.end]) {
			t.Fatal("replay bytes changed", goal)
		}
		if f.loans() != int32(min(4, goal)) || p.used.Load() != f.loans() {
			t.Fatalf("step %d held %d pool %d", goal, f.loans(), p.used.Load())
		}
		p.opening([32]byte{88})
	}
	p.opening(s.peer)
	s.replayCredit(f.base+ackStep, now.Add(time.Millisecond), path)
	if !f.draining || p.used.Load() != 4 {
		t.Fatal("late interactive sibling did not stop growth")
	}
	f.base = f.end - (flowCredit - pageSize) - 1
	s.shrinkReplay()
	if p.used.Load() != 4 {
		t.Fatal("premature return")
	}
	f.base++
	s.shrinkReplay()
	if p.used.Load() != 0 || f.loans() != 0 || f.draining {
		t.Fatal("failed to return all units")
	}
	have := make([]byte, f.end-f.base)
	if n := f.readAt(have, f.base); n != len(have) || !bytes.Equal(have, body[f.base:f.end]) {
		t.Fatal("shrink changed bytes")
	}
	s.Close()
	s.Close()
	if p.used.Load() != 0 || len(p.active) != 0 {
		t.Fatal("double release or retained peer")
	}
}

func TestQUICReplayGlobalLimit(t *testing.T) {
	p := new(ReplayBudget)
	p.SetLimit(8)
	var wg sync.WaitGroup
	sessions := make([]*Session, 48)
	for i := range sessions {
		s := replaySession(t, p, byte(i))
		sessions[i] = s
		wg.Go(func() {
			path := testReplayPath()
			f := s.flow
			f.sender = path.token
			now := time.Now()
			f.lastCredit = now
			f.base = flowCredit
			for range 8 {
				f.end = f.base + uint64(len(f.pages)*pageSize)
				now = now.Add(50 * time.Millisecond)
				pos := f.base + ackStep
				s.replayCredit(pos, now, path)
				f.base = pos
			}
		})
	}
	wg.Wait()
	var sum int32
	for _, s := range sessions {
		if s.flow.loans() > 4 {
			t.Fatal("one transfer consumed over half the pool")
		}
		sum += s.flow.loans()
	}
	if sum != 8 || p.used.Load() != 8 {
		t.Fatalf("used %d charged %d", sum, p.used.Load())
	}
	p.SetLimit(0)
	for _, s := range sessions {
		wg.Go(s.Close)
		wg.Go(s.Close)
	}
	wg.Wait()
	if p.used.Load() != 0 || len(p.active) != 0 {
		t.Fatal("release during shutdown")
	}
}

func TestQUICReplayPathChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := new(ReplayBudget)
		p.SetLimit(8)
		s := replaySession(t, p, 11)
		f := s.flow
		f.base = flowCredit
		f.end = 2 * flowCredit
		f.lastCredit = time.Now()
		a := WithReplayPath(t.Context(), testReplayPath().sample)
		b := WithReplayPath(t.Context(), testReplayPath().sample)
		// Exercise the actual handler. Stop each GET after its headers
		// without writing the synthetic body.
		request := func(ctx context.Context, proto int, method string, preview bool) {
			t.Helper()
			pos := f.base
			if method == "POST" {
				time.Sleep(40 * time.Millisecond)
				pos += ackStep
				f.end = f.base + uint64(len(f.pages)*pageSize)
			} else {
				stop, cancel := context.WithCancel(ctx)
				cancel()
				ctx = stop
			}
			req := httptest.NewRequestWithContext(ctx, method, "/", nil)
			req.ProtoMajor = proto
			if preview {
				req.Header.Set(previewHeader, "1")
			}
			out := httptest.NewRecorder()
			s.serveFlow(out, req, "flow/"+strconv.FormatUint(pos, 10), false)
			if out.Code != 200 && out.Code != 204 {
				t.Fatal("request", method, "returned", out.Code)
			}
		}
		request(a, 3, "GET", false)
		request(b, 3, "POST", false)
		if p.used.Load() != 0 {
			t.Fatal("receipt from another connection earned credit")
		}
		request(a, 3, "POST", false)
		request(t.Context(), 2, "GET", true)
		request(a, 3, "POST", false)
		if p.used.Load() != 2 || f.draining {
			t.Fatal("non-winning preview changed owner")
		}
		request(b, 3, "GET", false)
		request(a, 3, "POST", false)
		if !f.draining || p.used.Load() != 2 {
			t.Fatal("old connection extended loan after move")
		}
		s.Close()
		if p.used.Load() != 0 {
			t.Fatal("leaked handoff credits")
		}
	})
}

func TestQUICReplayPacedCancellation(t *testing.T) {
	for _, event := range []string{"response", "session", "complete"} {
		t.Run(event, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := new(ReplayBudget)
				p.SetLimit(8)
				if !p.acquire() {
					t.Fatal("missing loan")
				}
				s := replaySession(t, p, 11)
				f := s.flow
				f.resize(0, expandedCredit/pageSize)
				f.probeUntil = time.Now().Add(250 * time.Millisecond)
				s.outEOF = true
				f.append(make([]byte, 3*pageSize))
				ctx, cancel := context.WithCancel(WithReplayPath(t.Context(), testReplayPath().sample))
				defer cancel()
				path := ctx.Value(replayPathKey{}).(*replayPath)
				f.sender = path.token
				req := httptest.NewRequestWithContext(ctx, "GET", "/", nil)
				req.ProtoMajor = 3
				out := httptest.NewRecorder()
				done := make(chan struct{})
				start := time.Now()
				go func() {
					s.serveFlow(out, req, "flow/0", false)
					close(done)
				}()
				synctest.Wait()
				// The sender must release the session lock before waiting.
				s.mu.Lock()
				s.mu.Unlock()
				switch event {
				case "response":
					cancel()
				case "session":
					s.Close()
				}
				<-done
				if event == "complete" {
					if n := out.Body.Len(); n != 3*(pageSize+4)+4 {
						t.Fatal("truncated completion", n)
					}
					want := 2 * (250 * time.Millisecond * pageSize / expandedCredit)
					if elapsed := time.Since(start); elapsed != want {
						t.Fatal("unexpected pace", elapsed, want)
					}
				} else if n := out.Body.Len(); n != pageSize+4 || time.Since(start) != 0 {
					t.Fatal("delayed cancellation", n, time.Since(start))
				}
				s.Close()
				if p.used.Load() != 0 {
					t.Fatal("retained loan")
				}
			})
		})
	}
}
