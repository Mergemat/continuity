package exchange

import (
	"bytes"
	"crypto/rand"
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

type pacedBody struct{ io.Reader }

func (r pacedBody) Read(p []byte) (int, error) {
	if len(p) > 4 {
		time.Sleep(300 * time.Millisecond)
	}
	return r.Reader.Read(p)
}

func TestSlowStream(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		enabled, negotiated, failed bool
		paths                       []int
	}{
		{"disabled", false, true, false, []int{0}},
		{"incompatible", true, false, false, []int{0}},
		{"move once", true, true, false, []int{0, 1}},
		{"slow after cut", true, true, false, []int{0, 1, 0}},
		{"failed replacement", true, true, true, []int{0, 1, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				payload := make([]byte, 19*pageSize)
				rand.Read(payload)
				var got []int
				var paths [2]Path
				for i := range paths {
					paths[i] = Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						resp := &http.Response{TLS: testState(), ProtoMajor: 3 - i, Header: make(http.Header), StatusCode: 204, Body: http.NoBody}
						if r.Method == "POST" {
							return resp, nil
						}
						_, raw, _ := strings.Cut(r.URL.Path, "/flow/")
						pos, err := strconv.Atoi(raw)
						want := 0
						if len(got) > 0 {
							want = 7 * pageSize
							if tc.name == "slow after cut" {
								want = pageSize + (len(got)-1)*7*pageSize
							}
						}
						if err != nil || pos != want {
							t.Fatalf("unexpected offset %q after %v", raw, got)
						}
						got = append(got, i)
						if i == 1 && tc.failed {
							return nil, io.ErrUnexpectedEOF
						}
						var body bytes.Buffer
						for j := pos; j < len(payload); j += pageSize {
							binary.Write(&body, binary.BigEndian, uint32(pageSize))
							body.Write(payload[j : j+pageSize])
						}
						if tc.name == "slow after cut" && len(got) == 1 {
							body.Truncate(4 + pageSize)
						} else {
							binary.Write(&body, binary.BigEndian, endFrame)
						}
						resp.StatusCode = 200
						resp.Header.Set(flowHeader, flowVersion)
						resp.Body = io.NopCloser(pacedBody{&body})
						return resp, nil
					})}
				}
				c := NewClient(paths, 5*time.Second)
				if tc.enabled {
					c.SlowDownloadKbps = 1350
				}
				for i := range paths {
					c.ready[i].Store(true)
					c.negotiated[i].Store(i == 0 || tc.negotiated)
				}
				ep := new(memory)
				err := c.downloadFlow(t.Context(), ep)
				if err != nil || !bytes.Equal(payload, ep.dst.Bytes()) || !slices.Equal(got, tc.paths) || c.Active() != tc.paths[len(tc.paths)-1] || c.SlowSwitches() != uint64(min(1, len(tc.paths)-1)) {
					t.Fatal(err, ep.dst.Len(), got, c.Active(), c.SlowSwitches())
				}
			})
		})
	}
}

func TestPaceResets(t *testing.T) {
	for _, sample := range []struct {
		size    int
		elapsed time.Duration
	}{
		{0, time.Second}, {pageSize, 3 * time.Second}, {paceWindow, 100 * time.Millisecond},
	} {
		var p pace
		if p.observe(pageSize, 0, 1350) || p.observe(paceWindow, time.Second, 1350) || p.observe(sample.size, sample.elapsed, 1350) || p.observe(paceWindow, time.Second, 1350) {
			t.Fatal("non-consecutive slow windows", sample)
		}
	}
}

func TestPoolHeadStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := new(PathHistory)
		a := &Client{History: h, SlowDownloadKbps: 1350, timeout: time.Second}
		b := &Client{History: h, SlowDownloadKbps: 1350, timeout: time.Second}
		check := func(c *Client, i int, want time.Duration) {
			t.Helper()
			start := time.Now()
			c.headStart(t.Context(), i)
			if elapsed := time.Since(start); elapsed != want {
				t.Fatalf("path %d waited %v, want %v", i, elapsed, want)
			}
		}
		check(a, 0, 0)
		a.noteSlow(0)
		check(b, 0, 120*time.Millisecond)
		check(b, 1, 0)
		check(b, 2, 0)
		check(&Client{History: new(PathHistory), SlowDownloadKbps: 1350, timeout: time.Second}, 0, 0)
		check(&Client{History: h, timeout: time.Second}, 0, 0)
		time.Sleep(time.Minute)
		check(b, 0, 0)
		a.noteSlow(0)
		b.noteSlow(1)
		check(a, 0, 0)
		check(a, 1, 0)
	})
}
