package relay

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"continuity.local/continuity/internal/identity"
)

const (
	openHeader    = "Continuity-UDP-Open"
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

// Opening IDs are scoped to one certificate and are never accepted as
// resume handles. A single retry can recover a lost initial response.
func udpOpening(h http.Header, session string) (token string, retry, valid bool) {
	values := h.Values(openHeader)
	if len(values) == 0 {
		return "", false, true
	}
	if len(values) != 1 || session != "new" {
		return "", false, false
	}
	token, attempt, _ := strings.Cut(values[0], ".")
	if !validHandle(token) || strings.ToLower(token) != token || attempt != "0" && attempt != "1" {
		return "", false, false
	}
	return token, attempt == "1", true
}

type udpAttachment struct {
	ready       atomic.Bool
	sender      packetSender
	stop        context.CancelFunc
	retryWorker bool // registered before publication, released after the worker joins
}

const (
	udpPeerLimit  = 8
	maxRetiredUDP = 8
)

// Only one worker may read the socket. While that worker is submitting a
// reply it publishes the attachment under udpSession.mu. A handover may
// then transfer ownership of the socket without waiting for the old send.
// Each HTTP request has its own attachment, including opening retries.
type udpPeer struct {
	*net.UDPConn
	sending     atomic.Pointer[udpAttachment]
	timestamped bool
}

// The gateway owns the destination sockets independently of the request.
// Look up under Gateway.mu, then release it before taking udpSession.mu.
type udpSession struct {
	ctx           context.Context
	cancel        context.CancelFunc
	dial          udpDial
	stats         *GatewayUDPStats
	mu            sync.Mutex
	active        *udpAttachment
	opening       string // immutable under gateway lookup
	retried, used bool
	epoch         uint64
	resumable     bool
	peers         map[netip.AddrPort]*udpPeer
	retryHandlers int // includes any retired retry senders still in QUIC
	displaced     int // old writers still waiting for transport release
	workers       sync.WaitGroup
	idle, grace   *time.Timer
}

func (g *Gateway) bindUDP(device identity.Pin, p Policy, h http.Header, a *udpAttachment) (*udpSession, string, int) {
	id, epoch, ok := udpRequest(h)
	if !ok {
		return nil, "", http.StatusBadRequest
	}
	opening, retry, valid := udpOpening(h, id)
	if !valid {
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
		return u.replace(id, epoch, a)
	}
	if opening != "" {
		// There are at most 128 live associations. Look up before quota
		// checks so a lost response can be retried even at a limit of one.
		for k, u := range g.udp {
			if k.device == device && u.opening == opening {
				g.mu.Unlock()
				if !retry {
					return nil, "", http.StatusConflict
				}
				return u.replace(k.id, 0, a)
			}
		}
		if _, found := g.closed[key{device, "udp/" + opening}]; found {
			g.mu.Unlock()
			return nil, "", http.StatusGone
		}
		if len(g.closed) >= 16384 {
			g.mu.Unlock()
			return nil, "", http.StatusTooManyRequests
		}
	}
	defer g.mu.Unlock()
	if g.counts[device] >= p.Limit || len(g.active)+len(g.udp) >= 128 {
		return nil, "", http.StatusTooManyRequests
	}
	var raw [16]byte
	rand.Read(raw[:])
	k := key{device, hex.EncodeToString(raw[:])}
	ctx, cancel := context.WithCancel(g.ctx)
	u := &udpSession{opening: opening, retried: retry, ctx: ctx, cancel: cancel, dial: p.DialUDP, stats: p.UDPStats, active: a, resumable: id == "new", peers: make(map[netip.AddrPort]*udpPeer)}
	u.trackRetry(a)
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
		if opening != "" {
			g.closed[key{device, "udp/" + opening}] = time.Now().Add(90 * time.Second)
		}
		g.counts[device]--
		g.mu.Unlock()
	})
	if id == "new" {
		id = k.id
	}
	return u, id, http.StatusOK
}

// A retry worker can itself be waiting inside an old datagram send.
// Keep it charged to the association until the handler has joined it.
// Called before publication or under u.mu, before shutdown can wait.
func (u *udpSession) trackRetry(a *udpAttachment) {
	if a.retryWorker {
		u.retryHandlers++
		u.workers.Add(1)
	}
}

// Epoch zero is reserved for the second attempt at opening. An
// established session can only move via its server-issued resume handle.
func (u *udpSession) replace(id string, epoch uint64, a *udpAttachment) (*udpSession, string, int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.ctx.Err() != nil {
		return nil, "", http.StatusGone
	}
	if epoch == 0 {
		if u.epoch != 0 || u.retried || u.used {
			return nil, "", http.StatusConflict
		}
	} else if epoch <= u.epoch {
		return nil, "", http.StatusConflict
	}
	// Reserve before changing the epoch, active request or grace timer.
	// No new send can start while we hold the lock. Ongoing sends can
	// still finish, in which case that reader continues on its own.
	needed := u.displaced
	for _, peer := range u.peers {
		if peer.sending.Load() != nil {
			needed++
		}
	}
	if needed > maxRetiredUDP || a.retryWorker && u.retryHandlers >= 1+maxRetiredUDP {
		return nil, "", http.StatusTooManyRequests
	}
	if epoch == 0 {
		u.retried = true
	}
	if u.grace != nil {
		u.grace.Stop()
		u.grace = nil
	}
	if u.active != nil {
		u.active.stop()
	}
	u.trackRetry(a)
	u.active, u.epoch = a, epoch
	if epoch != 0 {
		u.stats.Handover()
	}
	for dst, peer := range u.peers {
		if peer.sending.Swap(nil) != nil {
			u.displaced++
			u.workers.Go(func() { u.replies(peer, dst) })
		}
	}
	return u, id, http.StatusOK
}

func (u *udpSession) detach(a *udpAttachment, keep bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if a.retryWorker {
		a.retryWorker = false
		u.retryHandlers--
		u.workers.Done()
	}
	if u.active != a {
		return
	}
	u.active = nil
	if !keep || u.ctx.Err() != nil {
		u.cancel()
		return
	}
	var pending *time.Timer
	pending = time.AfterFunc(udpGrace, func() {
		u.mu.Lock()
		defer u.mu.Unlock()
		if u.active == nil && u.grace == pending {
			u.cancel()
		}
	})
	u.grace = pending
}

func (u *udpSession) forward(a *udpAttachment, dst netip.AddrPort, payload []byte) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.active != a || u.ctx.Err() != nil {
		return
	}
	u.used = true
	u.idle.Reset(udpIdle)
	c := u.peers[dst]
	if c == nil {
		if len(u.peers) >= udpPeerLimit {
			return
		}
		conn, err := u.dial(dst)
		if err != nil {
			return
		}
		c = &udpPeer{UDPConn: conn, timestamped: u.stats != nil && enableUDPAge(conn)}
		u.peers[dst] = c
		u.workers.Go(func() { u.replies(c, dst) })
	}
	c.SetReadDeadline(time.Now().Add(30 * time.Second))
	c.SetWriteDeadline(time.Now().Add(time.Second))
	_, err := c.Write(payload)
	u.stats.Forward(err)
	if err != nil {
		c.Close()
	}
}

func (u *udpSession) replies(c *udpPeer, dst netip.AddrPort) {
	owner := true
	defer func() {
		u.mu.Lock()
		defer u.mu.Unlock()
		if !owner {
			u.displaced--
			return
		}
		c.Close()
		delete(u.peers, dst)
	}()
	var b [maxPacket + 1]byte
	header := udpHeader(b[:0], dst)
	for u.ctx.Err() == nil {
		var n int
		var age time.Duration
		var known bool
		var err error
		if c.timestamped {
			n, age, known, err = readUDPAge(c.UDPConn, b[len(header):])
		} else {
			n, err = c.Read(b[len(header):])
		}
		if err != nil {
			return
		}
		u.stats.Received(age, known)
		if n == 0 || n > maxPayload {
			continue
		}
		u.mu.Lock()
		a := u.active
		if a == nil || !a.ready.Load() {
			u.mu.Unlock()
			continue
		}
		c.sending.Store(a)
		u.mu.Unlock()
		var start time.Time
		if u.stats != nil {
			start = time.Now()
		}
		err = a.sender.send(b[:len(header)+n])
		// A replacement won this race if the token is no longer ours.
		// Never read, close or remove the new owner's socket on that path.
		owner = c.sending.CompareAndSwap(a, nil)
		if u.stats != nil {
			u.stats.Submitted(time.Since(start), err)
		}
		if err != nil {
			a.stop()
		}
		if !owner {
			return
		}
	}
}
