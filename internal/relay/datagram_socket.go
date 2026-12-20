package relay

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/Mergemat/continuity/internal/link"
)

type datagramHub struct {
	socket             *net.UDPConn
	downloads, packets bool
	routes             sync.Map // datagramID -> *datagramInbox
}

type inboundPacket struct {
	src  netip.AddrPort
	wire []byte
}
type datagramInbox struct {
	ip    netip.Addr
	queue chan inboundPacket
}

// One UDP listener per gateway. Unknown IDs and overflowing queues never
// trigger a dial or hold up another destination.
func (h *datagramHub) serve() {
	var buf [datagramSize + 1]byte
	for {
		n, src, err := h.socket.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			return
		}
		if n < 32 || n > datagramSize {
			continue
		}
		v, ok := h.routes.Load(datagramID(buf[:8]))
		if !ok {
			continue
		}
		box := v.(*datagramInbox)
		if src.Addr().Unmap() != box.ip {
			continue
		}
		select {
		case box.queue <- inboundPacket{src, append([]byte(nil), buf[:n]...)}:
		default:
		}
	}
}

func (h *datagramHub) register(ctx context.Context, w http.ResponseWriter, r *http.Request, local io.ReadWriteCloser) (io.ReadWriteCloser, func()) {
	addr, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return local, func() {}
	}
	var token [16]byte
	rand.Read(token[:])
	l, err := newDatagram(r.TLS, token, true)
	if err != nil {
		return local, func() {}
	}
	box := &datagramInbox{ip: addr.Addr().Unmap(), queue: make(chan inboundPacket, 32)}
	if _, found := h.routes.LoadOrStore(l.id, box); found {
		return local, func() {}
	}
	ctx, stop := context.WithCancel(ctx)
	reader := &datagramReader{ReadWriteCloser: local}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var peer netip.AddrPort
		for {
			select {
			case <-ctx.Done():
				return
			case msg := <-box.queue:
				if peer.IsValid() && msg.src != peer {
					continue
				}
				p, ok := l.open(msg.wire)
				if !ok {
					continue
				}
				if !peer.IsValid() {
					if len(p) != 0 {
						continue
					}
					peer = msg.src
					l.send = func(b []byte) error { _, err := h.socket.WriteToUDPAddrPort(b, peer); return err }
					reader.link.Store(l)
				}
				if len(p) == 0 {
					// Return only the same size probe. Require authenticated
					// application traffic before sending any larger response.
					l.write(nil)
					continue
				}
				l.confirm()
				if n, e := local.Write(p); e != nil || n != len(p) {
					return
				}
			}
		}
	}()
	w.Header().Set(datagramHeader, base64.RawURLEncoding.EncodeToString(token[:]))
	return reader, func() {
		h.routes.Delete(l.id)
		stop()
		local.Close()
		<-done
	}
}

func (n *Native) startDatagrams(ctx context.Context, path *flowPathConn, res *http.Response, reader *datagramReader, local io.ReadWriteCloser) func() {
	noop := func() {}
	token, err := base64.RawURLEncoding.DecodeString(res.Header.Get(datagramHeader))
	if err != nil || len(token) != 16 || len(res.Header.Values(datagramHeader)) != 1 {
		return noop
	}
	l, err := newDatagram(res.TLS, [16]byte(token), false)
	if err != nil {
		return noop
	}
	c, err := n.dialDatagram(ctx, path, l)
	if err != nil {
		return noop
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.nextProbe.Store(int64(time.Since(l.since) + datagramLease))
		if l.write(nil) != nil {
			return
		}
		reader.link.Store(l)
		defer reader.link.Store(nil)
		var buf [datagramSize + 1]byte
		for {
			size, e := c.Read(buf[:])
			if e != nil {
				return
			}
			p, ok := l.open(buf[:size])
			if !ok {
				continue
			}
			l.confirm()
			if len(p) == 0 {
				continue
			}
			if n, e := local.Write(p); e != nil || n != len(p) {
				return
			}
		}
	}()
	return func() {
		c.Close()
		local.Close()
		<-done
	}
}

func (n *Native) dialDatagram(ctx context.Context, path *flowPathConn, l *datagramLink) (net.Conn, error) {
	d := &net.Dialer{Timeout: time.Second}
	if n.config.Interface != "" {
		if err := link.BindDeviceIndex(d, n.config.Interface, n.flow.index); err != nil {
			return nil, err
		}
	}
	c, err := d.DialContext(ctx, "udp", path.addr)
	if err != nil {
		return nil, err
	}
	l.send = func(b []byte) error {
		c.SetWriteDeadline(time.Now().Add(time.Second))
		_, e := c.Write(b)
		return e
	}
	return c, nil
}
