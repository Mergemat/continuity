// Package packet terminates application TCP and UDP flows from an IP device.
package packet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Device preserves packet boundaries. Close must interrupt reads and writes.
type Device interface{ io.ReadWriteCloser }
type Handler interface {
	Allow(netip.AddrPort, bool) bool
	TCP(context.Context, net.Conn, netip.AddrPort)
	UDP(context.Context, net.Conn, netip.AddrPort)
}

const MTU = 1500

// Bound the application-facing TCP window on both sides of the local
// interface. Its short RTT needs much less buffering than the WAN path.
const localWindow = 128 << 10

type flows struct {
	ctx    context.Context
	h      Handler
	mu     sync.Mutex
	live   int
	limit  int
	closed bool
	wg     sync.WaitGroup
}

func (f *flows) take(dst netip.AddrPort, datagram bool) bool {
	if !f.h.Allow(dst, datagram) {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.live >= f.limit {
		return false
	}
	f.wg.Add(1)
	f.live++
	return true
}
func (f *flows) release() {
	f.mu.Lock()
	f.live--
	f.mu.Unlock()
	f.wg.Done()
}

func (f *flows) tcp(r *tcp.ForwarderRequest) {
	dst := r.ID().Local
	if !f.take(dst, false) {
		r.Complete(true)
		return
	}
	defer f.release()
	var q waiter.Queue
	ep, err := r.CreateEndpoint(&q)
	r.Complete(err != nil)
	if err != nil {
		return
	}
	// This is the app-facing leg on a single machine. Bound writes here
	// so one transfer cannot fill the shared output queue before local
	// acknowledgements arrive. The remote replay window is independent.
	ep.SocketOptions().SetSendBufferSize(localWindow, true)
	ep.SocketOptions().SetReceiveBufferSize(localWindow, true)
	c := gonet.NewTCPConn(&q, ep)
	defer c.Close()
	f.h.TCP(f.ctx, c, dst)
}
func (f *flows) udp(r *udp.ForwarderRequest) bool {
	dst := r.ID().Local
	if !f.take(dst, true) {
		return false
	}
	var q waiter.Queue
	ep, err := r.CreateEndpoint(&q)
	if err != nil {
		f.release()
		return false
	}
	go func() {
		defer f.release()
		c := gonet.NewUDPConn(&q, ep)
		defer c.Close()
		f.h.UDP(f.ctx, c, dst)
	}()
	return true
}

// Serve owns the device. There is no fallback to the host network.
func Serve(parent context.Context, dev Device, h Handler, limit int) error {
	return ServeReady(parent, dev, h, limit, nil)
}

// ServeReady signals the supervisor only after both packet pumps are installed.
func ServeReady(parent context.Context, dev Device, h Handler, limit int, ready func()) error {
	closeDevice := sync.OnceFunc(func() { dev.Close() })
	defer closeDevice()
	if limit < 1 || limit > 64 || h == nil {
		return errors.New("invalid packet handler or limit")
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	nic := channel.New(1024, MTU, "")
	defer nic.Close()
	defer s.Wait()
	closeStack := sync.OnceFunc(s.Close)
	defer closeStack()
	if err := s.CreateNIC(1, nic); err != nil {
		return fmt.Errorf("create IP device: %v", err)
	}
	if err := s.SetPromiscuousMode(1, true); err != nil {
		return fmt.Errorf("receive addresses: %v", err)
	}
	if err := s.SetSpoofing(1, true); err != nil {
		return fmt.Errorf("reply addresses: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	f := &flows{ctx: ctx, h: h, limit: limit}
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, localWindow, limit, f.tcp).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, f.udp).HandlePacket)
	stop := context.AfterFunc(ctx, closeDevice)
	defer stop()
	done := make(chan error, 2)
	go func() { done <- ingress(ctx, dev, nic) }()
	go func() { done <- egress(ctx, dev, nic) }()
	if ready != nil {
		ready()
	}
	err := <-done
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	cancel()
	closeDevice()
	<-done
	closeStack()
	f.wg.Wait()
	if parent.Err() != nil {
		return nil
	}
	return err
}

func ingress(ctx context.Context, d Device, nic *channel.Endpoint) error {
	var b [MTU + 1]byte
	for ctx.Err() == nil {
		n, err := d.Read(b[:])
		if err != nil {
			return err
		}
		if n < 20 || n > MTU {
			continue
		}
		var p tcpip.NetworkProtocolNumber
		switch b[0] >> 4 {
		case 4:
			p = ipv4.ProtocolNumber
		case 6:
			if n < 40 {
				continue
			}
			p = ipv6.ProtocolNumber
		default:
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), b[:n]...))})
		nic.InjectInbound(p, pkt)
		pkt.DecRef()
	}
	return ctx.Err()
}
func egress(ctx context.Context, d Device, nic *channel.Endpoint) error {
	for {
		pkt := nic.ReadContext(ctx)
		if pkt == nil {
			return ctx.Err()
		}
		view := pkt.ToView()
		pkt.DecRef()
		b := view.AsSlice()
		n, err := d.Write(b)
		view.Release()
		if err != nil {
			return err
		}
		if n != len(b) {
			return io.ErrShortWrite
		}
	}
}
