package relay

import (
	"context"
	"net"
	"time"
)

const secondConnectDelay = 500 * time.Millisecond

func dialGateway(ctx context.Context, d *net.Dialer, network, address string, firstConnect bool) (net.Conn, error) {
	if !firstConnect {
		return d.DialContext(ctx, network, address)
	}
	return connectGateway(ctx, func(ctx context.Context) (net.Conn, error) {
		return d.DialContext(ctx, network, address)
	})
}

// A lost SYN can delay the first launch by an entire retransmission
// interval. Give the original connect a head start, then allow one
// other source port on the same bound interface to finish first.
// This function deals only in TCP sockets. TLS starts after it returns.
func connectGateway(ctx context.Context, dial func(context.Context) (net.Conn, error)) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		conn net.Conn
		err  error
	}
	// Ownership passes to the caller only on an unbuffered send. Even
	// a dial completing concurrently with cancellation closes its socket.
	done := make(chan result)
	run := func() {
		c, err := dial(ctx)
		select {
		case done <- result{c, err}:
		case <-ctx.Done():
			if c != nil {
				c.Close()
			}
		}
	}
	go run()
	timer := time.NewTimer(secondConnectDelay)
	defer timer.Stop()
	pending := 1
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			pending++
			go run()
		case r := <-done:
			pending--
			if err := ctx.Err(); err != nil {
				if r.conn != nil {
					r.conn.Close()
				}
				return nil, err
			}
			if r.err == nil || pending == 0 {
				return r.conn, r.err
			}
		}
	}
}
