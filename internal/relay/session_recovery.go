package relay

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/session"
)

// The handle is meaningful only under the original authenticated device
// and grant. It never travels outside TLS or appears in diagnostics.
const (
	handleHeader  = "Continuity-Handle"
	receiptHeader = "Continuity-Received"
	attemptHeader = "Continuity-Generation"
	recoveryGrace = 15 * time.Second
)

type receipt struct {
	handle     string
	generation uint64
	received   uint64
}

func (r receipt) set(h http.Header) {
	if r.handle == "" {
		return
	}
	h.Set(handleHeader, r.handle)
	h.Set(attemptHeader, strconv.FormatUint(r.generation, 10))
	h.Set(receiptHeader, strconv.FormatUint(r.received, 10))
}
func parseReceipt(h http.Header) (receipt, bool) {
	id := h.Get(handleHeader)
	if id == "" {
		return receipt{}, headerIs(h, handleHeader, "") && headerIs(h, attemptHeader, "") && headerIs(h, receiptHeader, "")
	}
	if len(id) != 48 || !headerIs(h, handleHeader, id) {
		return receipt{}, false
	}
	raw, err := hex.DecodeString(id)
	if err != nil || hex.EncodeToString(raw) != id {
		return receipt{}, false
	}
	number := func(k string) (uint64, bool) {
		n, err := strconv.ParseUint(h.Get(k), 10, 64)
		return n, err == nil && headerIs(h, k, strconv.FormatUint(n, 10))
	}
	generation, ok := number(attemptHeader)
	received, valid := number(receiptHeader)
	return receipt{id, generation, received}, ok && valid && generation > 0
}

type attachment struct {
	cancel context.CancelFunc
	done   chan struct{}
}
type sessionLease struct {
	mu            sync.Mutex
	s             *session.Session
	cancel        context.CancelFunc
	udp, extended bool
	generation    uint64
	active        *attachment
	expiry        *time.Timer
	idle          bool
}

func (g *Gateway) reserveSession(device identity.Pin, p Policy, udp, extended bool, req receipt) (*sessionLease, string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ctx.Err() != nil || p.Limit < 1 {
		return nil, ""
	}
	if req.handle != "" {
		l := g.sessions[key{device, req.handle}]
		if l == nil || l.udp != udp || l.extended != extended {
			return nil, ""
		}
		return l, req.handle
	}
	// A check followed by a connection must leave the same room for
	// destinations as a connection alone. Only reclaim a detached
	// session that has no live flows and belongs to the same device.
	if g.carriers[device] > 0 {
		for k, old := range g.sessions {
			if k.device != device || !old.mu.TryLock() {
				continue
			}
			if old.active == nil && old.idle {
				old.cancel()
				delete(g.sessions, k)
				g.carriers[device]--
				old.mu.Unlock()
				break
			}
			old.mu.Unlock()
		}
	}
	if g.carriers[device] >= 4 || !g.fits(0, 1, 1) {
		return nil, ""
	}
	var random [24]byte
	rand.Read(random[:])
	id := hex.EncodeToString(random[:])
	k := key{device, id}
	if g.sessions[k] != nil {
		return nil, ""
	}
	ctx, cancel := context.WithCancel(g.ctx)
	l := &sessionLease{s: session.New(ctx, g.admission(device, p)), cancel: cancel, udp: udp, extended: extended}
	g.sessions[k] = l
	g.carriers[device]++
	g.workers.Go(func() {
		<-l.s.Done()
		cancel()
		l.mu.Lock()
		if l.expiry != nil {
			l.expiry.Stop()
		}
		l.mu.Unlock()
		g.mu.Lock()
		if g.sessions[k] == l {
			delete(g.sessions, k)
			g.carriers[device]--
		}
		g.mu.Unlock()
	})
	return l, id
}

// The previous stream must stop dispatching before the new response
// commits a receive position. Never run two upload readers in parallel.
func (l *sessionLease) bind(parent context.Context, req receipt) (context.Context, *session.Binding, func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.s.Closing() || req.generation <= l.generation {
		return nil, nil, nil
	}
	if old := l.active; old != nil {
		old.cancel()
		select {
		case <-old.done:
		case <-parent.Done():
			return nil, nil, nil
		case <-time.After(3 * time.Second):
			return nil, nil, nil
		}
	}
	if l.expiry != nil {
		l.expiry.Stop()
		l.expiry = nil
	}
	binding := l.s.Bind(req.received)
	if binding == nil {
		l.cancel()
		return nil, nil, nil
	}
	ctx, cancel := context.WithCancel(parent)
	a := &attachment{cancel: cancel, done: make(chan struct{})}
	l.generation = req.generation
	l.active = a
	release := func() {
		cancel()
		close(a.done)
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.active != a {
			return
		}
		l.active = nil
		l.idle = !l.s.HasFlows()
		if l.s.Closing() {
			l.cancel()
			return
		}
		gen := l.generation
		l.expiry = time.AfterFunc(recoveryGrace, func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.active == nil && l.generation == gen {
				l.cancel()
			}
		})
	}
	return ctx, binding, release
}
