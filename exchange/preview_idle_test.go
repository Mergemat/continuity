package exchange

import (
	"net/http"
	"testing"
	"time"
)

type idlePreviewSpy struct{ calls int }

func (*idlePreviewSpy) RoundTrip(*http.Request) (*http.Response, error) { panic("unexpected request") }
func (p *idlePreviewSpy) CloseIdleConnections()                         { p.calls++ }

func TestPreviewIdleScope(t *testing.T) {
	for _, tc := range []struct {
		name string
		path int
		size uint64
		won  bool
		kbps float64
		want bool
	}{
		{"no shifted preview", -1, 2 * flowCredit, false, 0, false},
		{"one MiB", 1, flowCredit, false, 0, false},
		{"lost on v4", 1, 2 * flowCredit, false, 0, true},
		{"lost on v6", 3, 2 * flowCredit, false, 0, true},
		{"incomplete winning sample", 1, 2 * flowCredit, true, 0, false},
		{"slow winner on v6", 3, 2 * flowCredit, true, 2200, true},
		{"fast winner on v4", 1, 2 * flowCredit, true, 3000, false},
		{"fast winner on v6", 3, 2 * flowCredit, true, 9200, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sp [8]idlePreviewSpy
			var clients [2]*Client
			for j := range clients {
				pair := func(i int, a string) [2]Path {
					return [2]Path{{Address: a, Transport: &sp[4*j+i]}, {Address: a, Transport: &sp[4*j+i+1]}}
				}
				clients[j] = NewDualClient(pair(0, "192.0.2.81:8443"), pair(2, "[2001:db8::81]:8443"), time.Second)
				clients[j].History = new(PathHistory)
				clients[j].PreferH2 = true
			}
			c := clients[0]
			c.received.Store(tc.size)
			c.previewed.Store(int32(1 + tc.path))
			if tc.won {
				c.timings.speedWins.Add(1)
				if tc.kbps != 0 {
					c.samples[tc.path] = bulkSample{at: time.Now(), kbps: tc.kbps}
				}
			}
			c.releaseSlowPreview()
			for i, s := range sp {
				want := 0
				if tc.want && i/2 == tc.path/2 {
					want = 1
				}
				if s.calls != want {
					t.Errorf("device=%d path=%d calls=%d want=%d", i/4, i%4, s.calls, want)
				}
			}
		})
	}
}
