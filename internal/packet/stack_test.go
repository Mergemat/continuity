package packet

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

type deny struct{}

func (deny) Allow(netip.AddrPort, bool) bool               { return false }
func (deny) TCP(context.Context, net.Conn, netip.AddrPort) { panic("unexpected stream") }
func (deny) UDP(context.Context, net.Conn, netip.AddrPort) { panic("unexpected datagram") }

type mockDevice struct {
	started chan struct{}
	closed  chan struct{}
	closes  atomic.Int32
}

func (m *mockDevice) Close() error {
	if m.closes.Add(1) == 1 {
		close(m.closed)
	}
	return nil
}
func (m *mockDevice) Read(b []byte) (int, error) {
	close(m.started)
	<-m.closed
	return 0, io.ErrClosedPipe
}
func (m *mockDevice) Write([]byte) (int, error) { return 0, errors.New("unexpected write") }

func TestDeviceOwnership(t *testing.T) {
	for _, limit := range []int{0, 1025, 1, 64, 65, 1024} {
		ctx, cancel := context.WithCancel(t.Context())
		dev := &mockDevice{started: make(chan struct{}), closed: make(chan struct{})}
		done := make(chan error, 1)
		go func() { done <- Serve(ctx, dev, deny{}, limit) }()
		valid := limit >= 1 && limit <= 1024
		select {
		case <-dev.started:
			if !valid {
				t.Fatal("started with invalid limit")
			}
		case <-dev.closed:
			if valid {
				t.Fatal("device closed before startup")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("startup blocked")
		}
		cancel()
		select {
		case err := <-done:
			if valid != (err == nil) || dev.closes.Load() != 1 {
				t.Fatalf("limit %d: err=%v closed %d times", limit, err, dev.closes.Load())
			}
		case <-time.After(2 * time.Second):
			t.Fatal("shutdown blocked")
		}
	}
}
