package link

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/Mergemat/continuity/exchange"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Exercise both configured families and a retired packet transport clone.
// Only in-memory pipe endpoints are created, including during shutdown.
func TestUplinkLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		life, cancel := context.WithCancel(t.Context())
		defer cancel()
		pool := new(Pool)
		var dials [2]atomic.Int32
		var peers []net.Conn
		for i, addr := range []string{"[2001:db8::1]:443", "192.0.2.1:443"} {
			h := &http.Transport{Protocols: http2Only(), DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != addr {
					t.Errorf("crossed family %q on %q", address, addr)
				}
				dials[i].Add(1)
				a, b := net.Pipe()
				peers = append(peers, b)
				return a, nil
			}}
			pool.carriers[i] = &carrier{Transport: h, address: addr}
			pool.paths = append(pool.paths, [2]exchange.Path{{Address: addr, Transport: &http3.Transport{}}, {Address: addr, Transport: h}})
		}
		pool.BindLifetime(life)
		defer pool.Close()
		defer func() {
			for _, peer := range peers {
				peer.Close()
			}
		}()
		type request struct {
			tr   *http.Transport
			addr string
		}
		var callers []request
		for i, pair := range pool.paths {
			for j, p := range pair {
				u := pool.Uplink(PacketPath{Address: p.Address, H2: j == 1})
				if u == nil || u.Preferred != 2*i+j || u.Paths[u.Preferred] != p {
					t.Fatal("wrong proven path")
				}
			}
			addr := pair[1].Address
			h := pair[1].Transport.(*http.Transport)
			pool.RetirePacketH2(addr, h)
			clone := pool.H2Transport(addr).(*http.Transport)
			if clone == h {
				t.Fatal("unchanged failed packet transport")
			}
			callers = append(callers, request{h, addr}, request{clone, addr})
		}
		if pool.Uplink(PacketPath{Address: "192.0.2.11:443"}) != nil {
			t.Fatal("unknown address")
		}
		done := make(chan error, len(callers))
		for _, call := range callers {
			conn, err := call.tr.DialContext(t.Context(), "tcp", call.addr)
			if err != nil {
				t.Fatal(err)
			}
			go func() { _, err := conn.Read(make([]byte, 1)); conn.Close(); done <- err }()
		}
		synctest.Wait()
		if len(done) != 0 {
			t.Fatal("closed before retirement")
		}
		cancel()
		synctest.Wait()
		if len(done) != len(callers) {
			t.Fatal("retirement left blocked readers")
		}
		for _, call := range callers {
			if err := <-done; err == nil {
				t.Fatal("read succeeded after retirement")
			}
			if _, err := call.tr.DialContext(t.Context(), "tcp", call.addr); !errors.Is(err, net.ErrClosed) {
				t.Fatal("late dial", err)
			}
		}
		for i := range dials {
			if dials[i].Load() != 2 {
				t.Fatal("redialed retired pool")
			}
		}
	})
}

func TestUplinkDialRetirement(t *testing.T) {
	for _, name := range []string{"pending", "late success", "quic"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				life, cancel := context.WithCancel(t.Context())
				defer cancel()
				pool := new(Pool)
				started := make(chan struct{})
				done := make(chan error, 1)
				var peer net.Conn
				h := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					close(started)
					<-ctx.Done()
					if name == "late success" {
						a, b := net.Pipe()
						peer = b
						return a, nil
					}
					return nil, ctx.Err()
				}}
				pool.carriers[0] = &carrier{Transport: h, address: "192.0.2.1:443"}
				pool.BindLifetime(life)
				if name == "quic" {
					h3 := &http3.Transport{Dial: func(ctx context.Context, _ string, _ *tls.Config, _ *quic.Config) (*quic.Conn, error) {
						close(started)
						<-ctx.Done()
						return nil, ctx.Err()
					}}
					pool.close = append(pool.close, func() { h3.Close() })
					go func() {
						r, _ := http.NewRequestWithContext(t.Context(), "GET", "https://192.0.2.1:443/flow/0", nil)
						_, err := h3.RoundTrip(r)
						done <- err
					}()
				} else {
					go func() { _, err := h.DialContext(t.Context(), "tcp", "192.0.2.1:443"); done <- err }()
				}
				<-started
				cancel()
				pool.Close()
				synctest.Wait()
				if len(done) != 1 || <-done == nil {
					t.Fatal("retired dial survived shutdown")
				}
				if peer != nil {
					defer peer.Close()
					if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
						t.Fatal("late socket not closed", err)
					}
				}
			})
		})
	}
}
