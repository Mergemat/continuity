package exchange

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

// Keep the response open while unrelated clients choose a transport.
func TestLiveBulkWindow(t *testing.T) {
	for _, name := range []string{"expiry", "cancel", "heartbeat", "ordinary hedge", "local delay"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const rtt = 250 * time.Millisecond
				h := &PathHistory{last: 1}
				h.rememberStart(0)
				h.rememberStart(1)
				client := func() *Client {
					c := NewClient([2]Path{{Address: "localhost"}, {Address: "localhost"}}, time.Second)
					c.History, c.PreferH2 = h, true
					return c
				}
				c := client()
				r, w := io.Pipe()
				defer w.Close()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				response := &http.Response{StatusCode: 200, ProtoMajor: 3, TLS: testState(), Header: http.Header{flowHeader: {flowVersion}}, Body: r}
				first := &firstStream{path: 0, response: response, cancel: func() {}, trialRTT: rtt}
				if name == "ordinary hedge" {
					first.trialRTT = 0
				}
				ep := new(liveEndpoint)
				if name == "local delay" {
					ep.delay = rtt
				}
				done := make(chan error, 1)
				go func() {
					done <- c.receive(ctx, 0, ep, make(chan uint64, 16), make([]byte, pageSize), false, false, first, nil)
				}()
				check := func(want int) {
					t.Helper()
					synctest.Wait()
					if i, ok := client().StartPath(); !ok || i != want || h.last != 1 || h.bulk != [4]bulkSample{} {
						t.Fatalf("path=%d ok=%t want=%d last=%d bulk=%v", i, ok, want, h.last, h.bulk)
					}
				}
				frame := trialFrames(bytes.Repeat([]byte{42}, pageSize), false)
				send := func(count int) {
					t.Helper()
					for range count {
						if _, err := w.Write(frame); err != nil {
							t.Fatal(err)
						}
					}
				}
				send(4)
				check(1)
				time.Sleep(80 * time.Millisecond)
				send(3)
				eligible := name != "ordinary hedge" && name != "local delay"
				if eligible {
					check(0)
				} else {
					check(1)
				}
				switch name {
				case "expiry":
					time.Sleep(rtt - 80*time.Millisecond)
					check(1) // The preceding frame just expired.
					send(3)
					check(0)
				case "heartbeat":
					if _, err := w.Write(binary.BigEndian.AppendUint32(nil, 0)); err != nil {
						t.Fatal(err)
					}
					check(1)
				}
				if name == "cancel" {
					cancel()
					w.CloseWithError(context.Canceled)
					if err := <-done; !errors.Is(err, context.Canceled) {
						t.Fatal(err)
					}
				} else {
					if _, err := w.Write(binary.BigEndian.AppendUint32(nil, endFrame)); err != nil {
						t.Fatal(err)
					}
					if err := <-done; err != nil {
						t.Fatal(err)
					}
				}
				check(1)
			})
		})
	}
}

type liveEndpoint struct {
	memory
	delay time.Duration
}

func (ep *liveEndpoint) Write(p []byte) (int, error) {
	if ep.dst.Len() == 3*pageSize {
		time.Sleep(ep.delay)
	}
	return ep.memory.Write(p)
}

func TestLiveBulkEligibility(t *testing.T) {
	for _, preferred := range []int{0, 1, 2, 3} {
		now := time.Now()
		h := &PathHistory{last: preferred, quickUntil: now.Add(time.Minute)}
		paths := [2]Path{{Address: "localhost"}, {Address: "localhost"}}
		c := NewDualClient(paths, paths, time.Second)
		c.History, c.PreferH2 = h, true
		other := preferred ^ 1
		for i := range 4 {
			h.rememberStart(i)
		}
		check := func(want int) {
			t.Helper()
			if i, ok := c.StartPath(); !ok || i != want {
				t.Fatalf("preferred %d got %d %t, want %d", preferred, i, ok, want)
			}
		}
		check(preferred)
		w := h.beginWinner(other)
		check(preferred)
		w.until = now.Add(time.Minute)
		check(other)
		h.last = preferred ^ 2
		check(preferred ^ 2)
		h.last = preferred
		c.PreferH2 = false
		check(preferred)
		c.PreferH2 = true
		c.SlowDownloadKbps = 1
		check(preferred)
		c.SlowDownloadKbps = 0
		c.opening = &startupPath{index: other}
		check(preferred)
		c.opening = nil
		h.until[other] = now.Add(time.Minute)
		check(preferred)
		h.until[other] = time.Time{}
		c.lost[other].Store(true)
		check(preferred)
		c.lost[other].Store(false)
		c.paths[other].Address = "other"
		check(preferred)
		c.paths[other].Address = "localhost"
		h.bulk[other] = bulkSample{at: now, slow: true, kbps: 100}
		h.bulk[preferred] = bulkSample{at: now, kbps: 800}
		check(preferred)
		h.bulk = [4]bulkSample{}
		h.startUntil[other] = time.Time{}
		check(preferred)
		h.rememberStart(other)
		newer := h.beginWinner(other)
		w.until = now.Add(time.Minute)
		check(preferred)
		newer.until = now.Add(time.Minute)
		h.withdraw(w)
		check(other)
		c.forgetStart(other, time.Now())
		h.rememberStart(other)
		w.until = now.Add(time.Minute)
		newer.until = now.Add(time.Minute)
		check(preferred) // A failed POST retires both old claims.
	}
}

// Exercise the real seven-page HTTP/2 comparison. Neither its staged
// prefix nor a partially overlapping foreground cursor buys a window.
func TestLiveBulkStaged(t *testing.T) {
	for _, committed := range []int{0, pageSize + 37} {
		synctest.Test(t, func(t *testing.T) {
			const pos = 123
			const rtt = 200 * time.Millisecond
			data := bytes.Repeat([]byte{37}, 7*pageSize)
			r, w := io.Pipe()
			defer w.Close()
			var paths [2]Path
			var c *Client
			paths[1].Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
				if req.Method == "POST" {
					return &http.Response{StatusCode: 204, ProtoMajor: 2, TLS: testState(), Body: http.NoBody}, nil
				}
				time.Sleep(rtt)
				c.received.Store(pos + uint64(committed))
				res := &http.Response{StatusCode: 200, ProtoMajor: 2, TLS: testState(), Header: make(http.Header)}
				AdvertiseStart(res.Header)
				res.Body = bufferedFrame{io.MultiReader(bytes.NewReader(trialFrames(data, false)), r), r}
				return res, nil
			})
			h := &PathHistory{quickUntil: time.Now().Add(time.Minute)}
			h.rememberStart(0)
			h.rememberStart(1)
			c = NewClient(paths, 4*time.Second)
			c.History, c.PreferH2 = h, true
			c.ready[1].Store(true)
			c.negotiated[1].Store(true)
			c.received.Store(pos)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			race := &frameRace{parent: t.Context()}
			wd := &watchdog{last: time.Now(), client: c, race: race, cancel: func() {}}
			wd.fetch(ctx, cancel, 1, pos, time.Now(), 2*time.Second)
			win := race.winner
			if win == nil || win.staged != len(data)-committed || win.trialRTT != rtt {
				t.Fatalf("wrong staged suffix for offset %d: %+v", committed, win)
			}
			ep := new(memory)
			done := make(chan error, 1)
			go func() {
				done <- c.receive(t.Context(), 1, ep, make(chan uint64, 16), make([]byte, pageSize), false, false, win, nil)
			}()
			check := func(want int) {
				t.Helper()
				synctest.Wait()
				if i, ok := c.StartPath(); !ok || i != want || c.samples[1].at.IsZero() != (want == 0) {
					t.Fatalf("offset=%d path=%d want=%d sample=%+v", committed, i, want, c.samples[1])
				}
			}
			check(0)
			if !bytes.Equal(ep.dst.Bytes(), data[committed:]) {
				t.Fatal("wrong cursor")
			}
			frame := trialFrames(make([]byte, pageSize), false)
			for window := range 2 {
				for range 3 {
					time.Sleep(10 * time.Millisecond)
					if _, err := w.Write(frame); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
				}
				check(window)
			}
			if _, err := w.Write(binary.BigEndian.AppendUint32(nil, endFrame)); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			c.rememberSuccess()
			if got := h.bulk[1].kbps; got < 26214 || got > 26215 {
				t.Fatalf("expected only two fresh 96 KiB windows in 60 ms, got %.3f kb/s", got)
			}
		})
	}
}
