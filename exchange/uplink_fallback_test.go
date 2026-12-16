package exchange

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

func TestUplinkCursorFallback(t *testing.T) {
	for _, tc := range []struct {
		name  string
		calls int
		ok    bool
	}{
		{"H2 fails", 2, true}, {"H3 fails", 2, true}, {"primary ok", 1, true},
		{"denied", 1, false}, {"TLS error", 1, false}, {"bad headers", 1, false}, {"cancel", 1, false}, {"changed", 1, false},
		{"wrong authority", 1, false}, {"missing peer", 1, false}, {"incompatible", 1, false}, {"disabled", 1, false},
		{"peer denied", 2, false}, {"peer wrong transport", 2, false}, {"peer unverified", 2, false}, {"both fail", 2, false}, {"deadline", 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				first := 1
				if tc.name == "H3 fails" {
					first = 0
				}
				j := first + 2 // current address order is the reverse of the original
				const addr = "[::1]:443"
				var paths [4]Path
				for i := range paths {
					paths[i] = Path{Address: [2]string{"127.0.0.1:443", addr}[i/2], Transport: roundTrip(func(*http.Request) (*http.Response, error) { t.Error("old transport used"); return nil, io.EOF })}
				}
				c := newClient(paths[:], time.Second)
				c.streaming.Store(true)
				c.target = "origin"
				c.received.Store(91)
				u := &Uplink{Paths: []Path{paths[2], paths[3], paths[0], paths[1]}, Preferred: first}
				current := u
				c.FollowUplink(func() *Uplink { return current }, nil)
				calls := 0
				for i := range 2 {
					u.Paths[i].Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
						calls++
						if r.Method != "GET" || r.URL.Path != "/"+c.id+"/flow/91" || r.Body != nil || r.Host != addr || r.URL.Host != addr || r.Header.Get("Exchange-Target") != "" || i != (first^(calls-1)) {
							t.Error("unexpected request")
						}
						h := make(http.Header)
						h.Set(flowHeader, flowVersion)
						resp := &http.Response{TLS: lateTLS(), ProtoMajor: 3 - i, Header: h, StatusCode: 200, Body: http.NoBody}
						if i == first {
							switch tc.name {
							case "primary ok":
								return resp, nil
							case "denied":
								resp.StatusCode = 403
								return resp, nil
							case "bad headers":
								h.Add(flowHeader, flowVersion)
								return resp, nil
							case "TLS error":
								return nil, &tls.CertificateVerificationError{Err: errors.New("pin")}
							case "cancel":
								cancel()
							case "changed":
								copy := *u
								current = &copy
							case "deadline":
								time.Sleep(300 * time.Millisecond)
							}
							return nil, io.ErrUnexpectedEOF
						}
						switch tc.name {
						case "peer denied":
							resp.StatusCode = 409
						case "peer unverified":
							resp.TLS = nil
						case "peer wrong transport":
							resp.ProtoMajor = 2
						case "both fail":
							return nil, io.EOF
						case "deadline":
							<-r.Context().Done()
							return nil, r.Context().Err()
						}
						return resp, nil
					})
				}
				switch tc.name {
				case "wrong authority":
					u.Paths[first^1].Address = "127.0.0.1:444"
				case "missing peer":
					u.Paths[first^1].Transport = nil
				case "disabled":
					c.disable(j ^ 1)
				case "incompatible":
					c.ready[j^1].Store(true)
				}
				limit := time.Now().Add(c.timeout)
				win, err := c.resumeUplink(ctx, u, j, limit)
				if win != nil {
					win.cancel()
					win.response.Body.Close()
				}
				if (err == nil) != tc.ok || (win != nil) != tc.ok || calls != tc.calls || win != nil && win.path != (j^(calls-1)) || time.Now().After(limit) {
					t.Fatalf("calls=%d won=%t error=%v", calls, win != nil, err)
				}
			})
		})
	}
}
