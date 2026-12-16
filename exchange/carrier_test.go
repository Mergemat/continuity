package exchange

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

type recordingCarrier struct {
	http.RoundTripper
	slow int
}

func (r *recordingCarrier) SlowCarrier() { r.slow++ }

func TestSlowCarrierRequiresWinningBulkTrial(t *testing.T) {
	for _, tc := range []string{"bulk", "manual", "unmanaged", "partial hedge", "short", "unverified", "failed"} {
		t.Run(tc, func(t *testing.T) {
			old := new(recordingCarrier)
			peer := roundTrip(func(r *http.Request) (*http.Response, error) {
				if r.Method == "POST" {
					return &http.Response{StatusCode: 204, ProtoMajor: 3, TLS: testState(), Body: http.NoBody}, nil
				}
				n := paceWindow
				if tc == "short" {
					n = pageSize
				}
				res := &http.Response{StatusCode: 200, ProtoMajor: 3, TLS: testState(), Header: http.Header{flowHeader: {flowVersion}}, Body: io.NopCloser(bytes.NewReader(trialFrames(make([]byte, n), true)))}
				if tc == "unverified" {
					res.TLS = nil
				}
				if tc == "failed" {
					res.StatusCode = 503
				}
				return res, nil
			})
			c := NewClient([2]Path{{Address: "localhost", Transport: peer}, {Address: "localhost", Transport: old}}, 4*time.Second)
			c.active.Store(1)
			c.ready[0].Store(true)
			c.negotiated[0].Store(true)
			c.PreferH2 = tc != "unmanaged"
			if tc == "manual" {
				c.SlowDownloadKbps = 5
			}
			span := 2 * time.Second
			if tc == "partial hedge" {
				span = 0
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			w := &watchdog{client: c, path: 1, last: time.Now(), race: &frameRace{}, cancel: func() {}}
			w.fetch(ctx, cancel, 0, 0, time.Now(), span)
			if win := w.race.winner; win != nil {
				win.response.Body.Close()
			}
			if (old.slow == 1) != (tc == "bulk") {
				t.Fatalf("notifications=%d", old.slow)
			}
		})
	}
}

type prefixResult struct {
	done              <-chan bool
	returned, offered bool
}

func (r *prefixResult) WaitForPrefix(done <-chan bool) { r.done = done }
func (r *prefixResult) RoundTrip(req *http.Request) (*http.Response, error) {
	select {
	case _, r.offered = <-r.done:
	case <-req.Context().Done():
	}
	r.returned = true
	return nil, context.Canceled
}

func TestRejectedPrefixReleasesStandby(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		peer := new(prefixResult)
		denied := roundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 403, ProtoMajor: 3, TLS: testState(), Body: http.NoBody}, nil
		})
		c := NewClient([2]Path{{Address: "localhost", Transport: denied}, {Address: "localhost", Transport: peer}}, time.Second)
		c.History = &PathHistory{quickUntil: time.Now().Add(time.Minute)}
		c.rememberStart(0)
		c.PreferH2 = true
		start := time.Now()
		if err := c.open(t.Context(), []byte("first")); !errors.Is(err, errRejected) {
			t.Fatal(err)
		}
		synctest.Wait()
		if !peer.returned || peer.offered || time.Since(start) != 0 {
			t.Fatal("opening rejection did not promptly withdraw standby")
		}
	})
}
