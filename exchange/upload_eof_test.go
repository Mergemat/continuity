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

type finalUploadRead struct{ *memory }

func (r finalUploadRead) Read(p []byte) (int, error) {
	n, err := r.memory.Read(p)
	if r.src.Len() == 0 {
		err = io.EOF
	}
	return n, err
}

func uploadEOFClient(t *testing.T, p Path) *Client {
	t.Helper()
	c := NewClient([2]Path{p, p}, 12*time.Second)
	c.Stall = 4 * time.Second
	for i := range c.paths {
		if _, _, err := c.request(t.Context(), i, "HEAD", "", nil, false); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func TestUploadEOFOverlap(t *testing.T) {
	const flight = 50 * time.Millisecond
	for _, tc := range []struct {
		name  string
		drain time.Duration
	}{
		{"fast", 100 * time.Millisecond},
		{"64Kibit", 8 * time.Second}, // two 32 KiB PUTs sharing the link
		{"fullWindow", 150 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				dst := &memory{src: bytes.NewReader(nil)}
				s := NewSession(ctx, dst)
				defer s.Close()
				base := bufferedUploadPath(s, nil)
				var start time.Time
				var sentAt time.Duration
				p := Path{Address: base.Address, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					if r.Method == "HEAD" {
						return base.Transport.RoundTrip(r)
					}
					// EOF arrives before the last data. The gateway must hold
					// it until the missing parts have been written in order.
					if r.ContentLength == 0 {
						sentAt = time.Since(start)
					} else if tc.name != "fullWindow" || r.URL.Path[33:] != "/0" {
						time.Sleep(tc.drain)
					}
					time.Sleep(flight)
					res, err := base.Transport.RoundTrip(r)
					time.Sleep(flight)
					return res, err
				})}
				c := uploadEOFClient(t, p)
				c.History = new(PathHistory)
				data := make([]byte, initialUpload)
				for i := range data {
					data[i] = byte(i / 1024)
				}
				src := &memory{src: bytes.NewReader(data)}
				var ep Endpoint = src
				var wantSent time.Duration
				if tc.name == "fullWindow" {
					// With no pool the first eight reads are 8 KiB. The
					// final read returns data AND EOF in the last slot.
					c.History = nil
					ep = finalUploadRead{src}
					wantSent = 2 * flight // first part acknowledged
				}
				start = time.Now()
				err := c.upload(ctx, ep, cancel, 0)
				elapsed := time.Since(start)
				_, retries := c.Counts()
				t.Logf("EOF sent at %v, elapsed=%v, serialized=%v, retries=%d", sentAt, elapsed, tc.drain+4*flight, retries)
				if err != nil || retries != 0 || c.Stalls() != 0 || sentAt != wantSent || elapsed != tc.drain+2*flight {
					t.Fatal("EOF outside the expected upload window", err)
				}
				s.mu.Lock()
				defer s.mu.Unlock()
				if !s.inEOF || !bytes.Equal(data, dst.dst.Bytes()) {
					t.Fatal("missing EOF or incorrect delivery")
				}
			})
		})
	}
}

func TestUploadEOFFailure(t *testing.T) {
	for _, scenario := range []string{"denied data", "late denied receipt", "denied EOF", "canceled"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				dst := &memory{src: bytes.NewReader(nil)}
				s := NewSession(ctx, dst)
				defer s.Close()
				base := bufferedUploadPath(s, nil)
				p := Path{Address: base.Address, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					if r.Method == "HEAD" {
						return base.Transport.RoundTrip(r)
					}
					eof := r.ContentLength == 0
					switch {
					case scenario == "late denied receipt":
						// The gateway commits both parts and acknowledges EOF
						// first. A subsequent invalid data receipt is fatal.
						res, err := base.Transport.RoundTrip(r)
						if !eof {
							time.Sleep(time.Second)
							res.StatusCode = http.StatusForbidden
						}
						return res, err
					case scenario == "denied data" && !eof, scenario == "denied EOF" && eof:
						defer r.Body.Close()
						time.Sleep(time.Second)
						return &http.Response{StatusCode: http.StatusForbidden, ProtoMajor: 2, TLS: testState(), Body: http.NoBody}, nil
					default:
						defer r.Body.Close()
						<-r.Context().Done()
						return nil, r.Context().Err()
					}
				})}
				c := uploadEOFClient(t, p)
				c.History = new(PathHistory)
				want := errRejected
				if scenario == "canceled" {
					want = errors.New("upload stopped")
					time.AfterFunc(time.Second, func() { cancel(want) })
				}
				start := time.Now()
				err := c.upload(ctx, &memory{src: bytes.NewReader(make([]byte, uploadStart))}, cancel, 0)
				attempts, retries := c.Counts()
				if !errors.Is(err, want) || time.Since(start) != time.Second || attempts != 4 || retries != 0 {
					t.Fatal("failure lost or delayed", err, time.Since(start), attempts, retries)
				}
				checkUploadBudget(t, &c.History.uploads, 0, 0)
			})
		})
	}
}

// Lose the oldest receipt after a complete window (including EOF) was
// committed. Its digest must still be available on the reserve path.
func TestUploadEOFReplay(t *testing.T) {
	for _, scenario := range []string{"oldest data", "standalone EOF"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				dst := &memory{src: bytes.NewReader(nil)}
				s := NewSession(ctx, dst)
				defer s.Close()
				base := bufferedUploadPath(s, nil)
				p := Path{Address: base.Address, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					res, err := base.Transport.RoundTrip(r)
					if r.Method == "PUT" && r.URL.Path[33:] == "/0" && err == nil {
						res.Body.Close()
						if scenario == "standalone EOF" {
							<-r.Context().Done()
							return nil, r.Context().Err()
						}
						time.Sleep(time.Second)
						return nil, io.ErrUnexpectedEOF
					}
					return res, err
				})}
				c := uploadEOFClient(t, p)
				c.paths[1] = base
				data := bytes.Repeat([]byte{'a'}, (window-1)*uploadFloor)
				wantElapsed := time.Second
				var stalls uint64
				if scenario == "standalone EOF" {
					data, wantElapsed, stalls = nil, c.Stall, 1
				}
				start := time.Now()
				err := c.upload(ctx, &memory{src: bytes.NewReader(data)}, cancel, 0)
				_, retries := c.Counts()
				if err != nil || time.Since(start) != wantElapsed || retries != 1 || c.Stalls() != stalls || !bytes.Equal(data, dst.dst.Bytes()) {
					t.Fatal("bad recovery", err, time.Since(start), retries, c.Stalls(), dst.dst.Len())
				}
			})
		})
	}
}
