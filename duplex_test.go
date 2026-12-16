package continuity

import (
	"bytes"
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

// Simulate a 64 KiB payload taking about 100 ms of a 500 ms progress
// budget. A full outstanding window takes more than three such budgets.
type pacedPipe struct{ net.Conn }

func (c pacedPipe) Write(b []byte) (int, error) {
	if len(b) > 512 {
		time.Sleep(time.Duration(len(b)) * 1500 * time.Nanosecond)
	}
	return c.Conn.Write(b)
}

type duplexEndpoint struct {
	start <-chan struct{}
	src   *bytes.Reader
	dst   bytes.Buffer
}

func (c *duplexEndpoint) Read(b []byte) (int, error)  { <-c.start; return c.src.Read(b) }
func (c *duplexEndpoint) Write(b []byte) (int, error) { return c.dst.Write(b) }
func (c *duplexEndpoint) Close() error                { return nil }
func (c *duplexEndpoint) CloseWrite() error           { return nil }

func TestBridgePacedDuplex(t *testing.T) {
	for _, fault := range []string{"cut", "lost ACKs", "blackout"} {
		t.Run(fault, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, b := pairedLinks(t, nil, net.Pipe)
				for _, p := range []Pair{a, b} {
					w := p.Standby.NetConn().(*wire)
					w.Conn = pacedPipe{w.Conn}
				}
				// The short reverse transfer must be acknowledged even while
				// the other side is replaying a full window after losing ACKs.
				forward := bytes.Repeat([]byte("ab"), window*blockSize)
				reverse := bytes.Repeat([]byte("cd"), window*blockSize)
				if fault == "lost ACKs" {
					reverse = reverse[:blockSize]
				}
				start := make(chan struct{})
				x := &duplexEndpoint{start: start, src: bytes.NewReader(forward)}
				y := &duplexEndpoint{start: start, src: bytes.NewReader(reverse)}
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				done := make(chan error, 2)
				go func() { done <- a.Bridge(ctx, x) }()
				go func() { done <- b.Bridge(ctx, y) }()
				// Complete both path bindings before introducing a fault.
				synctest.Wait()
				switch fault {
				case "cut":
					a.Primary.NetConn().(*wire).cut.Store(true)
					b.Primary.NetConn().(*wire).cut.Store(true)
				case "lost ACKs":
					b.Primary.NetConn().(*wire).drop.Store(true)
				case "blackout":
					for _, p := range []Pair{a, b} {
						p.Primary.NetConn().(*wire).drop.Store(true)
						p.Standby.NetConn().(*wire).drop.Store(true)
					}
				}
				began := time.Now()
				close(start)
				for range 2 {
					err := <-done
					if fault == "blackout" {
						if err == nil || time.Since(began) != 2*a.Timeout {
							t.Errorf("blackout after %v: %v", time.Since(began), err)
						}
					} else if err != nil {
						t.Error(err)
					}
				}
				if fault != "blackout" && (!bytes.Equal(y.dst.Bytes(), forward) || !bytes.Equal(x.dst.Bytes(), reverse)) {
					t.Errorf("duplex transfer mismatch, received %d and %d bytes", y.dst.Len(), x.dst.Len())
				}
			})
		})
	}
}
