package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestConnectGatewayImmediate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		var calls atomic.Int32
		start := time.Now()
		c, err := connectGateway(t.Context(), func(context.Context) (net.Conn, error) {
			calls.Add(1)
			time.Sleep(secondConnectDelay - time.Millisecond)
			return a, nil
		})
		if err != nil || c != a || calls.Load() != 1 || time.Since(start) >= secondConnectDelay {
			t.Fatalf("normal dial: calls %d, elapsed %v, err %v", calls.Load(), time.Since(start), err)
		}
		_, err = connectGateway(t.Context(), func(context.Context) (net.Conn, error) { calls.Add(1); return nil, net.ErrClosed })
		if !errors.Is(err, net.ErrClosed) || calls.Load() != 2 {
			t.Fatal("retried a completed failure")
		}
	})
}

func TestConnectGatewayLateSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		late, peer := net.Pipe()
		defer peer.Close()
		fast, b := net.Pipe()
		defer fast.Close()
		defer b.Close()
		start := time.Now()
		var calls atomic.Int32
		c, err := connectGateway(t.Context(), func(ctx context.Context) (net.Conn, error) {
			if calls.Add(1) == 1 {
				<-ctx.Done() // Cancellation raced a successful connect.
				return late, nil
			}
			return fast, nil
		})
		if c != fast || err != nil || time.Since(start) != secondConnectDelay {
			t.Fatalf("second dial after %v: %v", time.Since(start), err)
		}
		synctest.Wait()
		if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
			t.Fatal("unused connection left open")
		}
		if err := fast.SetDeadline(time.Time{}); err != nil {
			t.Fatal("winning socket closed")
		}
	})
}

func TestConnectGatewayFailedSecond(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		var calls atomic.Int32
		c, err := connectGateway(t.Context(), func(ctx context.Context) (net.Conn, error) {
			if calls.Add(1) > 1 {
				return nil, net.ErrClosed
			}
			time.Sleep(3 * secondConnectDelay)
			return a, nil
		})
		if err != nil || c != a || calls.Load() != 2 {
			t.Fatalf("first dial abandoned: %d attempts, %v", calls.Load(), err)
		}
	})
}

func TestConnectGatewayTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*secondConnectDelay)
		defer cancel()
		var calls, closed atomic.Int32
		dial := func(ctx context.Context) (net.Conn, error) {
			calls.Add(1)
			<-ctx.Done()
			closed.Add(1)
			return nil, ctx.Err()
		}
		for range 2 {
			if _, err := connectGateway(ctx, dial); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		if calls.Load() != 2 || closed.Load() != 2 {
			t.Fatalf("started %d stopped %d", calls.Load(), closed.Load())
		}
	})
}
