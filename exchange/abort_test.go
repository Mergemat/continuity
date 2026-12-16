package exchange

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The local endpoint goes away after the gateway has accepted the session.
type resetEndpoint struct {
	memory
	cause error
}

func (r *resetEndpoint) Read([]byte) (int, error) { return 0, r.cause }

func TestAbortInterruptedExchange(t *testing.T) {
	for _, scenario := range []string{"reset", "callback", "legacy", "failed open", "canceled", "no reply", "success"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			var aborts, closes, wrong atomic.Int32
			original := errors.New("local connection reset")
			transport := roundTrip(func(req *http.Request) (*http.Response, error) {
				h := make(http.Header)
				status := http.StatusNoContent
				switch req.Method {
				case http.MethodHead:
					status = http.StatusOK
					if scenario == "failed open" {
						status = http.StatusForbidden
					}
					if scenario != "legacy" {
						h.Set("Exchange-Abort", "1")
					}
				case http.MethodDelete, http.MethodPost:
					if strings.HasSuffix(req.URL.Path, "/abort") {
						aborts.Add(1)
						if req.Method != http.MethodPost || req.ContentLength != 0 || req.Header.Get("Exchange-Target") != "" || len(req.URL.Path) != len("/abort")+33 {
							wrong.Add(1)
						}
						if scenario == "no reply" {
							<-req.Context().Done()
							return nil, req.Context().Err()
						}
					} else {
						closes.Add(1)
					}
				}
				return &http.Response{StatusCode: status, Body: http.NoBody, Header: h, ProtoMajor: 2, TLS: testState()}, nil
			})
			p := Path{Address: "localhost", Transport: transport}
			c := NewClient([2]Path{p, p}, 3*time.Second)
			var ep Endpoint = &resetEndpoint{cause: original}
			if scenario == "success" {
				ep = &memory{src: bytes.NewReader(nil)}
			}
			start := time.Now()
			err := c.Connect(ctx, ep, "", func(e error) error {
				switch scenario {
				case "callback":
					return original
				case "canceled":
					cancel()
					return original
				}
				return nil
			})
			want, complete := int32(1), int32(0)
			switch scenario {
			case "legacy", "canceled", "failed open":
				want = 0
			case "success":
				want = 0
				complete = 1
			}
			if aborts.Load() != want || closes.Load() != complete || wrong.Load() != 0 {
				t.Fatalf("aborts=%d clean=%d malformed=%d", aborts.Load(), closes.Load(), wrong.Load())
			}
			if scenario == "failed open" {
				if err == nil {
					t.Fatal("accepted rejected session")
				}
			} else if scenario == "success" {
				if err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, original) {
				t.Fatalf("lost endpoint error: %v", err)
			}
			if scenario == "no reply" && time.Since(start) >= 2*time.Second {
				t.Fatal("an unresponsive abort blocked cleanup")
			}
		})
	}
}
