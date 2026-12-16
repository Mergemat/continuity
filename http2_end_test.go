package continuity

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type finalResponseConn struct {
	net.Conn
	final atomic.Bool
	drop  bool
}

func (c *finalResponseConn) Write(b []byte) (int, error) {
	if c.final.Load() {
		if c.drop {
			return len(b), nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return c.Conn.Write(b)
}

// Arm the fault only when the server actually receives the client's
// half-close, before it schedules the acknowledgement of that FIN.
type finalRequestEnd struct {
	*net.TCPConn
	response *finalResponseConn
}

func (e finalRequestEnd) CloseWrite() error {
	e.response.final.Store(true)
	return e.TCPConn.CloseWrite()
}

func TestHTTP2FinalAck(t *testing.T) {
	for _, mode := range []string{"delayed", "lost"} {
		t.Run(mode, func(t *testing.T) {
			a, b := tlsLinks(t, []string{"h2"})
			w := b.Primary.NetConn().(*wire)
			response := &finalResponseConn{Conn: w.Conn, drop: mode == "lost"}
			w.Conn = response
			left, client := endpoints(t)
			right, server := endpoints(t)
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			c, s := make(chan error, 1), make(chan error, 1)
			go func() { c <- a.BridgeHTTP2(ctx, client, false) }()
			go func() { s <- b.BridgeHTTP2(ctx, finalRequestEnd{server, response}, true) }()
			transfer(t, left, right, "hello")
			transfer(t, right, left, "reply")
			if err := right.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if tail, err := io.ReadAll(left); err != nil || len(tail) != 0 {
				t.Fatalf("response tail %d bytes: %v", len(tail), err)
			}
			transfer(t, left, right, "last")
			if mode == "lost" {
				b.Standby.NetConn().(*wire).drop.Store(true)
			}
			if err := left.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if tail, err := io.ReadAll(right); err != nil || len(tail) != 0 {
				t.Fatalf("request tail %d bytes: %v", len(tail), err)
			}
			serverErr, clientErr := <-s, <-c
			if !response.final.Load() {
				t.Fatal("did not reach the terminal ACK")
			}
			if mode == "lost" {
				if clientErr == nil || ctx.Err() != nil {
					t.Fatalf("lost terminal ACK, client %v, context %v", clientErr, ctx.Err())
				}
			} else if serverErr != nil || clientErr != nil {
				t.Errorf("client %v, server %v", clientErr, serverErr)
			}
		})
	}
}
