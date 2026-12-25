package relay

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
)

// muxHub demultiplexes incoming UDP packets on the gateway listener by
// 8-byte session ID using pooled buffers (zero allocations on hot path).
type muxHub struct {
	socket *net.UDPConn
	routes sync.Map // muxID -> *muxInbox
}

func (h *muxHub) serve() {
	bp := getMuxBuf()
	defer func() { putMuxBuf(bp) }()
	for {
		buf := *bp
		n, src, err := h.socket.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if n <= muxOverhead || n > muxMaxWire || buf[0]&0xC0 != 0x40 {
			continue
		}
		v, ok := h.routes.Load(muxID(buf[1:9]))
		if !ok {
			continue
		}
		box := v.(*muxInbox)
		if src.Addr().Unmap() != box.ip {
			continue
		}
		select {
		case box.queue <- muxPacketMsg{src: src, buf: bp, n: n}:
			bp = getMuxBuf()
		default:
		}
	}
}

func (h *muxHub) grant(conn *connection, r *http.Request, w http.ResponseWriter, g *gateway, device identity.Pin, p policy) {
	conn.offer.Do(func() {
		addr, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			return
		}
		var token [16]byte
		rand.Read(token[:])
		c, err := newMuxCipher(r.TLS, token, true)
		if err != nil {
			return
		}
		box := &muxInbox{ip: addr.Addr().Unmap(), queue: make(chan muxPacketMsg, 4096)}
		if _, exists := h.routes.LoadOrStore(c.id, box); exists {
			return
		}
		sess := newMuxSession(conn.lifetime, c, true, g.muxAccept(device, p))
		activeIDs := []muxID{c.id}
		var idMu sync.Mutex
		sess.onRotateCID = func(newID muxID) bool {
			if _, exists := h.routes.LoadOrStore(newID, box); exists {
				return false
			}
			idMu.Lock()
			activeIDs = append(activeIDs, newID)
			var retire []muxID
			if len(activeIDs) > 2 {
				retire = append(retire, activeIDs[:len(activeIDs)-2]...)
				activeIDs = activeIDs[len(activeIDs)-2:]
			}
			idMu.Unlock()
			for _, old := range retire {
				h.routes.Delete(old)
			}
			return true
		}
		sess.startServer(h.socket, box)
		go func() {
			<-sess.done
			idMu.Lock()
			for _, id := range activeIDs {
				h.routes.Delete(id)
			}
			idMu.Unlock()
		}()
		w.Header().Set(muxHeader, base64.RawURLEncoding.EncodeToString(token[:]))
	})
}

func (n *Native) dialMuxSocket(ctx context.Context, path *flowPathConn) (net.Conn, error) {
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
	tuneUDPSocket(c)
	return c, nil
}
