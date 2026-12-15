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

// Keep the upload queue busy throughout the exchange, including after
// headers arrive. Only the first GET's header wait can use that signal.
func TestFlowGETDuringUpload(t *testing.T) {
	const sec, silent = time.Second, time.Minute
	for _, tc := range []struct {
		name          string
		busy, initial bool
		headers, body time.Duration
		want          time.Duration
		stalls        uint64
	}{
		{"healthy idle", false, true, 2 * sec, 2 * sec, 4 * sec, 0},
		{"idle missing headers", false, true, silent, 0, 4 * sec, 1},
		{"queued headers", true, true, 10 * sec, 2 * sec, 12 * sec, 0},
		{"queued missing headers", true, true, silent, 0, 12 * sec, 0},
		{"early headers stalled body", true, true, sec, silent, 5 * sec, 1},
		{"late headers stalled body", true, true, 10 * sec, silent, 14 * sec, 1},
		{"renewal at zero", true, false, silent, 0, 4 * sec, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				path := Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					select {
					case <-r.Context().Done():
						return nil, r.Context().Err()
					case <-time.After(tc.headers):
					}
					var wire bytes.Buffer
					binary.Write(&wire, binary.BigEndian, endFrame)
					h := make(http.Header)
					h.Set(flowHeader, flowVersion)
					body := &heldFrame{r.Context(), tc.body, &wire}
					return &http.Response{StatusCode: 200, Header: h, ProtoMajor: 2, TLS: testState(), Body: io.NopCloser(body)}, nil
				})}
				c := NewClient([2]Path{path, path}, 12*sec)
				c.Stall = 4 * sec
				c.History = new(PathHistory)
				c.streaming.Store(true)
				c.ready[1].Store(true)
				c.negotiated[1].Store(true)
				if tc.busy {
					q := &c.History.uploads
					n, err := q.admit(t.Context(), initialUpload, true)
					if err != nil {
						t.Fatal(err)
					}
					defer q.release(n, uploadFloor, uploadFloor)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 30*sec)
				defer cancel()
				start := time.Now()
				err := c.receive(ctx, 0, new(memory), nil, make([]byte, pageSize), true, tc.initial, nil, nil)
				elapsed := time.Since(start)
				var wantErr error
				if tc.headers == silent || tc.body == silent {
					wantErr = context.Canceled
				}
				if !errors.Is(err, wantErr) || elapsed != tc.want || c.Stalls() != tc.stalls {
					t.Fatalf("elapsed=%v stalls=%d err=%v, want %v %d %v", elapsed, c.Stalls(), err, tc.want, tc.stalls, wantErr)
				}
			})
		})
	}
}
