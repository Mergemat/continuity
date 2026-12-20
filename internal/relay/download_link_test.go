package relay

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mergemat/continuity/internal/flowwire"
)

// Drive the actual sender, receiver and ACK timers using virtual time.
// A finite queue drops excess traffic instead of hiding it in a long delay.
type downloadLink struct {
	mbps           int
	next           time.Time
	bytes, dropped int
}

func (l *downloadLink) send(peer *datagramLink, receive func([]byte)) func([]byte) error {
	// Match the socket's single reader, even though each timer runs
	// its callback in a different goroutine.
	var reader sync.Mutex
	return func(p []byte) error {
		now := time.Now()
		l.bytes += len(p)
		if l.next.Sub(now) > 60*time.Millisecond {
			l.dropped++
			return nil
		}
		if l.next.Before(now) {
			l.next = now
		}
		l.next = l.next.Add(time.Duration(8*len(p)) * time.Microsecond / time.Duration(l.mbps))
		packet := bytes.Clone(p)
		time.AfterFunc(l.next.Sub(now)+150*time.Millisecond, func() {
			reader.Lock()
			defer reader.Unlock()
			if data, ok := peer.open(packet); ok {
				receive(data[streamPrefix:])
			}
		})
		return nil
	}
}

type downloadSink struct {
	bytes.Buffer
	end time.Time
}

func (w *downloadSink) Write(p []byte) (int, error) { w.end = time.Now(); return w.Buffer.Write(p) }
func (*downloadSink) Close() error                  { return nil }

func TestDownloadLink(t *testing.T) {
	f := newFixture(t, 4, nil)
	f.check(t)
	path := f.client.flow.live
	req, err := f.client.flowRequest(t.Context(), path, http.MethodHead)
	if err != nil {
		t.Fatal(err)
	}
	res, err := path.h.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	payload := bytes.Repeat([]byte("Flow"), 250000)
	for i, rate := range []int{2, 5, 10, 20, 50, 100} {
		t.Run(fmt.Sprintf("%dMbps", rate), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var shared downloadPath
				shared.expanded = true
				for pass := range 3 {
					token := [16]byte{42, byte(i), byte(pass)}
					tx, err := newDatagram(res.TLS, token, true)
					if err != nil {
						t.Fatal(err)
					}
					rx, err := newDatagram(res.TLS, token, false)
					if err != nil {
						t.Fatal(err)
					}
					s := newDownloadSender(downloadPipe{1, tx}, &shared)
					s.activate()
					q := downloadInbox{pipe: downloadPipe{1, rx}, queue: make(chan []byte, 256), expanded: true}
					down, up := downloadLink{mbps: rate}, downloadLink{mbps: 5}
					tx.send = down.send(rx, func(p []byte) { q.queue <- p })
					rx.send = up.send(tx, s.control)
					var sink downloadSink
					_, stop := q.start(t.Context(), &sink)
					blocks := make(chan *downloadBlock, 128)
					recycle := make(chan *downloadBlock, cap(blocks))
					for data := payload; len(data) > 0; {
						b := new(downloadBlock)
						b.n = copy(b.data[:flowwire.MaxPayload-downloadPrefix], data)
						data = data[b.n:]
						if len(data) == 0 {
							b.err = io.EOF
						}
						blocks <- b
					}
					start := time.Now()
					err = s.transfer(t.Context(), blocks, recycle, func(_ uint64, p []byte) error {
						if len(p) > 0 {
							return fmt.Errorf("unexpected fallback after %v", time.Since(start))
						}
						return nil
					})
					stop()
					if err != nil || !bytes.Equal(sink.Bytes(), payload) {
						t.Fatalf("pass %d delivered %d bytes, %v", pass, sink.Len(), err)
					}
					if down.dropped != 0 || down.bytes > 1100000 {
						t.Fatalf("pass %d exceeded path capacity: %d drops, %d bytes", pass, down.dropped, down.bytes)
					}
					t.Logf("pass=%d body=%v wire=%d dropped=%d window=%d", pass, sink.end.Sub(start).Round(time.Millisecond), down.bytes, down.dropped, shared.current())
				}
			})
		})
	}
}
