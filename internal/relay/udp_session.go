package relay

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"continuity.local/continuity/internal/identity"
)

const (
	sessionHeader = "Continuity-UDP-Session"
	epochHeader   = "Continuity-UDP-Epoch"
	udpGrace      = 10 * time.Second
)

// A fresh request may omit the extension (legacy) or request a new
// handle. A resume is always explicit and can never allocate a session.
func udpRequest(h http.Header) (id string, epoch uint64, ok bool) {
	ids, epochs := h.Values(sessionHeader), h.Values(epochHeader)
	if len(ids) == 0 && len(epochs) == 0 {
		return "", 0, true
	}
	if len(ids) != 1 {
		return "", 0, false
	}
	if ids[0] == "new" && len(epochs) == 0 {
		return "new", 0, true
	}
	if !validHandle(ids[0]) || len(epochs) != 1 {
		return "", 0, false
	}
	n, err := strconv.ParseUint(epochs[0], 10, 64)
	return ids[0], n, err == nil && n != 0
}

func validHandle(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

type udpAttachment struct {
	ready  atomic.Bool
	sender packetSender
	stop   context.CancelFunc
}

// The gateway owns the destination sockets independently of the request.
// Look up under Gateway.mu, then release it before taking udpSession.mu.
type udpSession struct {
	ctx         context.Context
	cancel      context.CancelFunc
	dial        udpDial
	mu          sync.Mutex
	active      *udpAttachment
	epoch       uint64
	resumable   bool
	peers       map[netip.AddrPort]*net.UDPConn
	workers     sync.WaitGroup
	idle, grace *time.Timer
}

func (g *Gateway) bindUDP(device identity.Pin, p Policy, h http.Header, a *udpAttachment) (*udpSession, string, int) {
	id, epoch, ok := udpRequest(h)
	if !ok {
		return nil, "", http.StatusBadRequest
	}
	g.mu.Lock()
	if g.ctx.Err() != nil {
		g.mu.Unlock()
		return nil, "", http.StatusServiceUnavailable
	}
	if epoch > 0 {
		u := g.udp[key{device, id}]
		g.mu.Unlock()
		if u == nil || !u.resumable {
			return nil, "", http.StatusGone
		}
		u.mu.Lock()
		defer u.mu.Unlock()
		if u.ctx.Err() != nil {
			return nil, "", http.StatusGone
		}
		if epoch <= u.epoch {
			return nil, "", http.StatusConflict
		}
		if u.grace != nil {
			u.grace.Stop()
			u.grace = nil
		}
		if u.active != nil {
			u.active.stop()
		}
		u.active, u.epoch = a, epoch
		return u, id, http.StatusOK
	}
	defer g.mu.Unlock()
	if g.counts[device] >= p.Limit || len(g.active)+len(g.udp) >= 128 {
		return nil, "", http.StatusTooManyRequests
	}
	var raw [16]byte
	rand.Read(raw[:])
	k := key{device, hex.EncodeToString(raw[:])}
	ctx, cancel := context.WithCancel(g.ctx)
	u := &udpSession{ctx: ctx, cancel: cancel, dial: p.DialUDP, active: a, resumable: id == "new", peers: make(map[netip.AddrPort]*net.UDPConn)}
	u.idle = time.AfterFunc(udpIdle, cancel)
	g.udp[k] = u
	g.counts[device]++
	g.workers.Go(func() {
		<-ctx.Done()
		u.mu.Lock()
		u.idle.Stop()
		if u.grace != nil {
			u.grace.Stop()
		}
		if u.active != nil {
			u.active.stop()
			u.active = nil
		}
		for _, c := range u.peers {
			c.Close()
		}
		u.mu.Unlock()
		u.workers.Wait()
		g.mu.Lock()
		delete(g.udp, k)
		g.counts[device]--
		g.mu.Unlock()
	})
	if id == "new" {
		id = k.id
	}
	return u, id, http.StatusOK
}

func (u *udpSession) detach(a *udpAttachment, keep bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.active != a {
		return
	}
	u.active = nil
	if !keep || u.ctx.Err() != nil {
		u.cancel()
		return
	}
	epoch := u.epoch
	u.grace = time.AfterFunc(udpGrace, func() {
		u.mu.Lock()
		defer u.mu.Unlock()
		if u.active == nil && u.epoch == epoch {
			u.cancel()
		}
	})
}

func (u *udpSession) forward(a *udpAttachment, dst netip.AddrPort, payload []byte) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.active != a || u.ctx.Err() != nil {
		return
	}
	u.idle.Reset(udpIdle)
	c := u.peers[dst]
	if c == nil {
		if len(u.peers) >= 8 {
			return
		}
		var err error
		c, err = u.dial(dst)
		if err != nil {
			return
		}
		u.peers[dst] = c
		u.workers.Go(func() { u.replies(c, dst) })
	}
	c.SetReadDeadline(time.Now().Add(30 * time.Second))
	c.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := c.Write(payload); err != nil {
		c.Close()
	}
}

func (u *udpSession) replies(c *net.UDPConn, dst netip.AddrPort) {
	defer func() {
		c.Close()
		u.mu.Lock()
		delete(u.peers, dst)
		u.mu.Unlock()
	}()
	var b [maxPacket + 1]byte
	header := udpHeader(b[:0], dst)
	for u.ctx.Err() == nil {
		n, err := c.Read(b[len(header):])
		if err != nil {
			return
		}
		if n == 0 || n > maxPayload {
			continue
		}
		u.mu.Lock()
		a := u.active
		u.mu.Unlock()
		if a != nil && a.ready.Load() && a.sender.send(b[:len(header)+n]) != nil {
			a.stop()
		}
	}
}
