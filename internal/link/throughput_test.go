package link

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/identity"
)

// Only the experiment disables a transport. Never modify the shared
// transport pool or the machine's routes to pin one of the measurements.
type disabledPath struct{}

func (disabledPath) RoundTrip(*http.Request) (*http.Response, error) { return nil, io.ErrClosedPipe }

// A directed trial holds the second HEAD until the first has opened.
// It never delays payloads or modifies either transport after opening.
type waitForOpen struct {
	http.RoundTripper
	gate <-chan struct{}
}

func (w waitForOpen) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == "HEAD" {
		select {
		case <-w.gate:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
	return w.RoundTripper.RoundTrip(r)
}

type measuredSink struct {
	*bytes.Reader
	bytesOut bytes.Buffer
	ack, end time.Time
}

func (s *measuredSink) Write(p []byte) (int, error) {
	n, err := s.bytesOut.Write(p)
	if s.ack.IsZero() && s.bytesOut.Len() >= 64 {
		s.ack = time.Now()
	}
	return n, err
}
func (s *measuredSink) CloseWrite() error { s.end = time.Now(); return nil }
func (*measuredSink) Close() error        { return nil }

// TestLabThroughput uses the primary address of a disposable packet-lab
// gateway. All three modes share warm physical links but retain separate
// path history. The gateway terminates the synthetic target locally.
func TestLabThroughput(t *testing.T) {
	file := os.Getenv("CONTINUITY_THROUGHPUT_LAB")
	if file == "" {
		t.Skip("requires isolated packet-lab")
	}
	var cfg struct {
		Identity, Remote, Interface string
		Peer                        string `json:"server_certificate"`
	}
	raw, err := os.ReadFile(file)
	if err != nil || json.Unmarshal(raw, &cfg) != nil || cfg.Interface == "" {
		t.Fatal("bad profile")
	}
	tlsCfg, _, err := identity.Load(cfg.Identity, []string{cfg.Peer}, false)
	if err != nil {
		t.Fatal("missing identity or pin")
	}
	d := new(net.Dialer)
	if BindDevice(d, cfg.Interface) != nil {
		t.Fatal("interface unavailable")
	}
	pool, err := NewPool(t.Context(), tlsCfg, d, cfg.Remote, cfg.Remote, "")
	if err != nil {
		t.Fatal("pool setup failed")
	}
	defer pool.Close()
	const auto = 2
	var history [3]exchange.PathHistory
	// Reverse the pinned order for the second round.
	orders := [][]int{{1, 0, auto}, {0, 1, auto}}
	first := -1
	switch os.Getenv("CONTINUITY_LAB_FIRST") {
	case "":
	case "h2":
		first = 1
	case "h3":
		first = 0
	default:
		t.Fatal("expected h2 or h3")
	}
	if first >= 0 {
		orders = [][]int{{auto}, {auto}, {auto}}
	}
	for round, order := range orders {
		for _, mode := range order {
			name := []string{"h3", "h2", "auto"}[mode]
			t.Run(name, func(t *testing.T) {
				paths := pool.paths[0]
				gate := make(chan struct{})
				if first >= 0 && round == 0 {
					paths[first^1].Transport = waitForOpen{paths[first^1].Transport, gate}
				}
				if mode != auto {
					paths[mode^1].Transport = disabledPath{}
				}
				c := exchange.NewClient(paths, 12*time.Second)
				c.History = &history[mode]
				c.Stall = 4 * time.Second
				c.TraceDownload = true
				c.HedgeFrames = true
				const size = 640 << 10
				var header [40]byte
				rand.Read(header[:32])
				binary.BigEndian.PutUint32(header[36:], size)
				ep := &measuredSink{Reader: bytes.NewReader(header[:])}
				ctx, cancel := context.WithTimeout(t.Context(), 65*time.Second)
				defer cancel()
				initial := -1
				start := time.Now()
				err := c.Connect(ctx, ep, "1.1.1.1:8443", func(e error) error {
					if e == nil {
						initial = c.Active()
						close(gate)
					}
					return nil
				})
				if err != nil || initial < 0 {
					t.Fatalf("mode=%s round=%d exchange failed elapsed=%v", name, round+1, time.Since(start))
				}
				data := ep.bytesOut.Bytes()
				if ep.end.IsZero() || ep.ack.IsZero() || !c.Streaming() || len(data) != size+96 || !bytes.Equal(data[:32], header[:32]) {
					t.Fatal("incomplete response")
				}
				empty := sha256.Sum256(nil)
				sum := sha256.Sum256(data[64 : 64+size])
				if !bytes.Equal(data[32:64], empty[:]) || !bytes.Equal(data[64+size:], sum[:]) {
					t.Fatal("digest mismatch")
				}
				if first >= 0 && round == 0 && initial != first {
					t.Fatal("wrong initial path")
				}
				attempts, wins, _, _ := c.FrameHedges()
				opened := c.Opened()
				if mode != auto && (initial != mode || c.Active() != mode || opened[mode^1]) {
					t.Fatal("unexpected path")
				}
				elapsed := ep.end.Sub(start)
				_, retries := c.Counts()
				t.Logf("mode=%s round=%d initial=%s final=%s ack_ms=%d total_ms=%d body_ms=%d mbps=%.3f retries=%d switches=%d stalls=%d hedges=%d wins=%d bulk=%d hints=%d", name, round+1, Protocol(initial), Protocol(c.Active()), ep.ack.Sub(start).Milliseconds(), elapsed.Milliseconds(), ep.end.Sub(ep.ack).Milliseconds(), float64(size*8)/1e6/elapsed.Seconds(), retries, c.SlowSwitches(), c.Stalls(), attempts, wins, c.BulkHedges(), c.BulkHeadStarts())
			})
		}
	}
}
