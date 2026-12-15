package exchange

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// After a complete prefix the transport delivers one byte every second.
// It never goes idle for four seconds, yet the application sees no progress.
type trickle struct {
	ctx context.Context
	src *bytes.Reader
}

func (b trickle) Read(p []byte) (int, error) {
	select {
	case <-b.ctx.Done():
		return 0, b.ctx.Err()
	case <-time.After(time.Second):
		return b.src.Read(p[:1])
	}
}
func TestTrickleResume(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		authenticated, compatible bool
		offset                    int
	}{
		{"payload", true, true, 4},
		{"header", true, true, 1},
		{"no reserve", false, false, 4},
		{"legacy reserve", true, false, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				prefix := bytes.Repeat([]byte{0x6b}, pageSize)
				suffix := []byte("0123456789abcdef0123456789abcdef")
				var paths [2]Path
				var cursors []int
				for i := range paths {
					paths[i] = Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						_, raw, _ := strings.Cut(r.URL.Path, "/flow/")
						pos, err := strconv.Atoi(raw)
						if r.Method != "GET" || err != nil {
							t.Fatal("bad request")
						}
						cursors = append(cursors, pos)
						var data bytes.Buffer
						binary.Write(&data, binary.BigEndian, uint32(len(suffix)))
						data.Write(suffix)
						binary.Write(&data, binary.BigEndian, endFrame)
						var reader io.Reader = &data
						if i == 0 {
							var initial bytes.Buffer
							binary.Write(&initial, binary.BigEndian, uint32(len(prefix)))
							initial.Write(prefix)
							initial.Write(data.Next(tc.offset))
							reader = io.MultiReader(&initial, trickle{r.Context(), bytes.NewReader(data.Bytes())})
						}
						h := make(http.Header)
						h.Set(flowHeader, flowVersion)
						return &http.Response{TLS: testState(), StatusCode: 200, ProtoMajor: 3 - i, Header: h, Body: io.NopCloser(reader)}, nil
					})}
				}
				c := NewClient(paths, 12*time.Second)
				c.Stall = 4 * time.Second
				c.streaming.Store(true)
				c.TraceDownload = true
				c.ready[0].Store(true)
				c.negotiated[0].Store(true)
				c.negotiated[1].Store(tc.compatible)
				c.ready[1].Store(tc.authenticated)
				ep := new(memory)
				ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
				defer cancel()
				err := c.downloadFlow(ctx, ep)
				elapsed := time.Since(start)
				_, retries := c.Counts()
				t.Logf("elapsed=%v cursors=%v stalls=%d retries=%d delivered=%d", elapsed, cursors, c.Stalls(), retries, ep.dst.Len())
				if err != nil || !bytes.Equal(ep.dst.Bytes(), append(prefix, suffix...)) {
					t.Fatal("incorrect application bytes", err)
				}
				if tc.compatible {
					frame, _, _, _ := c.DownloadTimings()
					if frame != 4000 || c.FrameTimeouts() != 1 || elapsed != c.Stall || !slices.Equal(cursors, []int{0, pageSize}) || c.Stalls() != 1 || retries != 1 || c.Active() != 1 {
						t.Fatal("missed bounded recovery")
					}
				} else if len(cursors) != 1 || retries != 0 || c.Stalls() != 0 {
					t.Fatal("interrupted the only compatible path")
				}
			})
		})
	}
}

type slowLocal struct{ memory }

func (ep *slowLocal) Write(b []byte) (int, error) {
	if ep.dst.Len() == 0 {
		time.Sleep(7 * time.Second)
	}
	return ep.memory.Write(b)
}

// The reserve must stay idle while the application is slow. A heartbeat
// completes a frame even when no application bytes are available.
func TestDownloadWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var wire bytes.Buffer
		for range 3 {
			binary.Write(&wire, binary.BigEndian, uint32(0))
		}
		for range ackStep / pageSize {
			binary.Write(&wire, binary.BigEndian, uint32(pageSize))
			wire.Write(make([]byte, pageSize))
		}
		binary.Write(&wire, binary.BigEndian, endFrame)
		path := Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			h := make(http.Header)
			h.Set(flowHeader, flowVersion)
			return &http.Response{TLS: testState(), ProtoMajor: 3, Header: h, StatusCode: 200, Body: io.NopCloser(&delayedHeartbeats{Reader: &wire})}, nil
		})}
		c := NewClient([2]Path{path, path}, 12*time.Second)
		c.Stall = 4 * time.Second
		c.TraceDownload = true
		c.HedgeFrames = true
		c.streaming.Store(true)
		c.ready[1].Store(true)
		c.negotiated[1].Store(true)
		ep := new(slowLocal)
		updates := make(chan uint64)
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		go func() {
			time.Sleep(19 * time.Second)
			select {
			case <-ctx.Done():
			case <-updates:
			}
		}()
		if err := c.receive(ctx, 0, ep, updates, make([]byte, pageSize), true, true, nil, &frameRace{parent: ctx}); err != nil {
			t.Fatal(err)
		}
		frame, local, queue, hb := c.DownloadTimings()
		if frame != 2000 || local != 7000 || queue != 6000 || hb != 3 || c.frameHedges.Load() != 0 || c.Stalls() != 0 || ep.dst.Len() != ackStep {
			t.Fatal("incorrect wait attribution", frame, local, queue, hb, c.Stalls(), ep.dst.Len())
		}
	})
}

type delayedHeartbeats struct {
	io.Reader
	n int
}

func (d *delayedHeartbeats) Read(b []byte) (int, error) {
	if d.n < 3 {
		time.Sleep(2 * time.Second)
	}
	d.n++
	return d.Reader.Read(b)
}

func TestCursorRetrySkipsLegacy(t *testing.T) {
	c := NewDualClient([2]Path{}, [2]Path{}, 12*time.Second)
	c.streaming.Store(true)
	for i := range c.paths {
		c.ready[i].Store(true)
	}
	c.negotiated[0].Store(true)
	c.negotiated[1].Store(true)
	var tried attempts
	if next, ok := c.retry(0, &tried); !ok || next != 1 {
		t.Fatal("blocks-only path selected", next, ok)
	}
	c.disable(0)
	c.disable(1)
	tried = 0
	if _, ok := c.retry(0, &tried); ok {
		t.Fatal("fell back to known incompatible peer")
	}
}
