package exchange

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type recoveryH2Path struct {
	roundTrip
	selected atomic.Bool
}

func (p *recoveryH2Path) UseRecoveryConn() { p.selected.Store(true) }

func newRecoveryH2Client(p *recoveryH2Path) *Client {
	off := roundTrip(func(*http.Request) (*http.Response, error) { return nil, io.ErrClosedPipe })
	c := NewClient([2]Path{{Address: "localhost", Transport: off}, {Address: "localhost", Transport: p}}, 12*time.Second)
	c.History = new(PathHistory)
	c.PreferH2, c.HedgeFrames, c.Stall = true, true, 4*time.Second
	c.target = "origin.invalid:443"
	c.active.Store(1)
	c.streaming.Store(true)
	c.ready[1].Store(true)
	c.negotiated[1].Store(true)
	return c
}

func TestManagedHTTP2Recovery(t *testing.T) {
	for _, mode := range []string{"prefix", "put", "credit", "cursor", "both time out", "healthy", "early error", "cancel", "denied", "unverified"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				p := new(recoveryH2Path)
				c := newRecoveryH2Client(p)
				data := []byte("unchanged")
				start := time.Now()
				calls := 0
				p.roundTrip = func(req *http.Request) (*http.Response, error) {
					calls++
					method, key, body := "PUT", "/1", data
					switch mode {
					case "prefix":
						method, key = "POST", ""
						if calls == 2 {
							method, body = "HEAD", nil
						}
						if req.Header.Get("Exchange-Target") != c.target {
							t.Error("opening changed target")
						}
					case "credit":
						method, key, body = "POST", "/flow/1024", nil
					case "cursor":
						method, key, body = "GET", "/flow/1024", nil
					}
					var got []byte
					if req.Body != nil {
						got, _ = io.ReadAll(req.Body)
						req.Body.Close()
					}
					if req.Method != method || req.URL.Path != "/"+c.id+key || !bytes.Equal(body, got) {
						t.Errorf("unexpected attempt %d: %s %s %q", calls, req.Method, req.URL.Path, got)
					}
					if calls > 2 || p.selected.Load() != (calls == 2 && mode != "early error") {
						t.Errorf("wrong connection on attempt %d", calls)
					}
					res := &http.Response{Header: make(http.Header), Body: http.NoBody, TLS: testState(), ProtoMajor: 2, StatusCode: 204}
					switch mode {
					case "cancel":
						cancel()
						return nil, ctx.Err()
					case "unverified":
						res.TLS = nil
					case "denied":
						res.StatusCode = 403
					case "healthy":
					case "early error":
						if calls == 1 {
							return nil, context.DeadlineExceeded
						}
					default:
						if calls == 1 || mode == "both time out" {
							<-req.Context().Done()
							return nil, req.Context().Err()
						}
					}
					if method == "HEAD" || method == "GET" {
						res.StatusCode = 200
						res.Header.Set("Exchange-Connected", "1")
						AdvertiseStart(res.Header)
					}
					if method == "GET" {
						res.Body = io.NopCloser(bytes.NewReader([]byte{0, 0, 0, 2, 'o', 'k', 255, 255, 255, 255}))
					}
					return res, nil
				}
				var err error
				switch mode {
				case "prefix":
					c.ready[1].Store(false)
					c.streaming.Store(false)
					c.History.rememberStart(1)
					err = c.open(ctx, data)
				case "cursor":
					c.received.Store(1024)
					dst := new(memory)
					err = c.downloadFlow(ctx, dst)
					if dst.dst.String() != "ok" || c.received.Load() != 1026 {
						t.Error("wrong committed cursor")
					}
				case "credit":
					_, _, err = c.doWithCredit(ctx, "POST", "/flow/1024", nil, 1024)
				default:
					_, _, err = c.do(ctx, "PUT", "/1", data)
				}
				wantErr := mode == "cancel" || mode == "denied" || mode == "unverified" || mode == "both time out"
				attempts, elapsed := 2, c.timeout
				switch mode {
				case "healthy", "cancel", "denied", "unverified":
					attempts, elapsed = 1, 0
				case "early error":
					elapsed = 0
				case "both time out":
					elapsed *= 2
				}
				if calls != attempts || time.Since(start) != elapsed || (err != nil) != wantErr || p.selected.Load() != (elapsed > 0) {
					t.Fatalf("calls=%d elapsed=%v bounded=%v err=%v", calls, time.Since(start), p.selected.Load(), err)
				}
			})
		})
	}
}

func TestManagedHTTP2RecoveryScope(t *testing.T) {
	for _, mode := range []string{"dual", "standalone", "reserve", "manual", "retired", "published", "attached", "other host", "removed"} {
		p := new(recoveryH2Path)
		c := newRecoveryH2Client(p)
		switch mode {
		case "dual":
			c.paths = append(c.paths, c.paths...)
		case "standalone":
			c.PreferH2 = false
		case "reserve":
			c.ready[0].Store(true)
			c.negotiated[0].Store(true)
		case "manual":
			c.SlowDownloadKbps = 1000
		case "retired":
			retired := make(chan struct{})
			close(retired)
			c.retired = retired
		case "published":
			c.uplink = func() *Uplink { return &Uplink{Paths: c.paths, Preferred: 1} }
		case "attached":
			c.attached.Store(new(Uplink))
		case "other host":
			c.paths[0].Address = "other.invalid"
		case "removed":
			c.disable(1)
		}
		c.recoverHTTP2(1)
		if p.selected.Load() {
			t.Error(mode, "used a recovery connection")
		}
	}
}
