package exchange

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func lateTLS() *tls.ConnectionState {
	state := testState()
	state.HandshakeComplete = true
	return state
}

// Run the opening checks, active stream, regular retry and last-resort
// cursor GET through the ordinary client code. No DropAddress shortcut.
func TestLateFamilyCursor(t *testing.T) {
	for _, tc := range []struct {
		name    string
		probes  int
		success bool
	}{
		{"normal", 1, true}, {"alternate timeout at open", 1, true},
		{"not managed", 0, false}, {"no target", 0, false}, {"no delivery", 0, false},
		{"opening denied", 0, false}, {"opening identity", 0, false}, {"legacy", 0, false},
		{"pending", 0, false}, {"disabled", 0, false}, {"unclassified", 0, false},
		{"old retry denied", 0, false}, {"old retry identity", 0, false}, {"old retry healthy", 0, true},
		{"late 403", 1, false}, {"late 404", 1, false}, {"duplicate mode", 1, false},
		{"wrong protocol", 1, false}, {"missing TLS", 1, false}, {"unfinished handshake", 1, false}, {"late timeout", 1, false},
		{"no new bytes", 1, false}, {"canceled", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var paths [4]Path
				var c *Client
				var old, probes int
				for i := range paths {
					addr := [2]string{"127.0.0.1:443", "[::1]:443"}[i/2]
					paths[i] = Path{Address: addr, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						h := make(http.Header)
						h.Set(flowHeader, flowVersion)
						h.Set("Exchange-Connected", "1")
						const prefix = "\x00\x00\x00\x03abc\x00\x00\x00\x03d"
						const suffix = "\x00\x00\x00\x03def\xff\xff\xff\xff"
						res := &http.Response{StatusCode: 200, TLS: lateTLS(), ProtoMajor: 3 - i%2, Header: h, Body: io.NopCloser(strings.NewReader(suffix))}
						if r.Method == http.MethodHead {
							switch i {
							case 1:
								return res, nil
							case 2:
								switch tc.name {
								case "opening denied":
									res.StatusCode = 403
									return res, nil
								case "opening identity":
									return nil, &tls.CertificateVerificationError{Err: errors.New("invalid pin")}
								case "unclassified":
									return nil, io.ErrUnexpectedEOF
								case "legacy":
									h.Del(flowHeader)
									return res, nil
								case "alternate timeout at open":
									return nil, context.DeadlineExceeded
								}
							}
							return nil, syscall.ENETUNREACH
						}
						if i == 1 {
							old++
							if old == 1 {
								res.Body = io.NopCloser(strings.NewReader(prefix))
								if tc.name == "no delivery" {
									res.Body = http.NoBody
								}
								return res, nil
							}
							if old > 2 {
								t.Fatal("repeated stale cursor")
							}
							time.Sleep(3 * time.Second)
							switch tc.name {
							case "old retry healthy":
								return res, nil
							case "old retry denied":
								res.StatusCode = 403
								return res, nil
							case "old retry identity":
								return nil, &tls.CertificateVerificationError{Err: errors.New("wrong SAN")}
							}
							return nil, syscall.EHOSTUNREACH
						}
						probes++
						if i != 3 || r.Method != "GET" || r.Host != addr || r.URL.Scheme != "https" || r.URL.Host != addr || r.URL.Path != "/"+c.id+"/flow/3" || r.Body != nil || r.Header.Get("Exchange-Target") != "" || r.Header.Get("Exchange-Start") != "" {
							t.Fatal("wrong reattachment request")
						}
						switch tc.name {
						case "late 403":
							res.StatusCode = 403
						case "late 404":
							res.StatusCode = 404
						case "duplicate mode":
							h.Add(flowHeader, flowVersion)
						case "wrong protocol":
							res.ProtoMajor = 3
						case "unfinished handshake":
							res.TLS.HandshakeComplete = false
						case "missing TLS":
							res.TLS = nil
						case "no new bytes":
							res.Body = io.NopCloser(strings.NewReader("\x00\x00\x00\x03d"))
						case "canceled":
							time.AfterFunc(time.Second, cancel)
							fallthrough
						case "late timeout":
							<-r.Context().Done()
							return nil, r.Context().Err()
						}
						return res, nil
					})}
				}
				c = NewDualClient([2]Path(paths[:2]), [2]Path(paths[2:]), 12*time.Second)
				c.PreferH2 = tc.name != "not managed"
				c.Stall = 4 * time.Second
				c.target = "192.0.2.1:443"
				if tc.name == "no target" {
					c.target = ""
				}
				for i := range paths {
					if i == 2 && tc.name == "pending" {
						continue
					}
					_, _, _ = c.request(ctx, i, http.MethodHead, "", nil, false)
				}
				if tc.name == "disabled" {
					c.disable(3)
				}
				c.streaming.Store(true)
				c.active.Store(1)
				ep := new(memory)
				start := time.Now()
				err := c.downloadFlow(ctx, ep)
				elapsed := time.Since(start)
				want := "abc"
				if tc.success {
					want = "abcdef"
				} else if tc.name == "no delivery" {
					want = ""
				}
				if (err == nil) != tc.success || ep.dst.String() != want || probes != tc.probes || old != 2 {
					t.Fatal("incorrect recovery", err, ep.dst.String(), old, probes)
				}
				if tc.name == "late timeout" && elapsed != 12*time.Second || tc.name == "canceled" && elapsed != 4*time.Second {
					t.Fatal("changed deadline", elapsed)
				}
				if tc.probes > 0 && tc.success || tc.name == "no new bytes" {
					if c.Active() != 3 || !c.ready[3].Load() || !c.negotiated[3].Load() || c.confirmed.Load() != 3 || c.StartedWithPrefix() || c.canAbort[3].Load() {
						t.Fatal("wrong proof or capability")
					}
				} else if c.Active() != 1 || c.ready[3].Load() || !tc.success && c.confirmed.Load() != 0 {
					t.Fatal("promoted invalid path")
				}
			})
		})
	}
}

func TestLateFamilyCredit(t *testing.T) {
	for _, name := range []string{"receipt", "rejection", "covered", "other request", "timeout"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var c *Client
				var primary, reserve int
				var paths [4]Path
				for i := range paths {
					paths[i] = Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						if i == 1 {
							primary++
							if primary == 2 {
								time.Sleep(3 * time.Second)
							}
							return nil, syscall.ENETDOWN
						}
						reserve++
						if i != 3 || r.Method != "POST" || r.URL.Path != "/"+c.id+"/flow/3" || r.Body != nil || r.Header.Get("Exchange-Target") != "" {
							t.Fatal("wrong recovery receipt")
						}
						status := 204
						switch name {
						case "covered":
							c.confirmCredit(3)
							return nil, syscall.ENETDOWN
						case "rejection":
							c.confirmCredit(3)
							status = 403
						case "timeout":
							<-r.Context().Done()
							return nil, r.Context().Err()
						}
						return &http.Response{StatusCode: status, ProtoMajor: 2, TLS: lateTLS(), Body: http.NoBody}, nil
					})}
				}
				c = NewDualClient([2]Path(paths[:2]), [2]Path(paths[2:]), 12*time.Second)
				c.PreferH2 = true
				c.target = "192.0.2.1:443"
				c.streaming.Store(true)
				c.ready[1].Store(true)
				c.negotiated[1].Store(true)
				c.unreachable[2].Store(true)
				c.unreachable[3].Store(true)
				c.received.Store(3)
				c.active.Store(1)
				start := time.Now()
				var err error
				if name == "other request" {
					_, _, err = c.do(t.Context(), "PUT", "/1", []byte("a"))
				} else {
					_, _, err = c.doWithCredit(t.Context(), "POST", "/flow/3", nil, 3)
				}
				if name == "timeout" && time.Since(start) != 12*time.Second {
					t.Fatal("extended deadline")
				}
				if name == "rejection" && !errors.Is(err, errRejected) {
					t.Fatal("covered explicit rejection")
				}
				expected := 1
				if name == "other request" {
					expected = 0
				}
				if (err == nil) != (name == "receipt" || name == "covered") || primary != 2 || reserve != expected || c.Active() != 1 || c.ready[3].Load() || c.negotiated[3].Load() {
					t.Fatal(err, primary, reserve, c.Active(), c.OpenedPaths())
				}
			})
		})
	}
}
