// Package relay binds concurrent Exchange sessions to authenticated devices.
package relay

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/capacity"
	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/ports"
)

type Dial func(context.Context, string) (exchange.Endpoint, error)
type Policy struct {
	UDPStats *GatewayUDPStats
	Extra    ports.Grant
	Web      bool
	DialUDP  udpDial
	Dial     Dial
	Limit    int
}
type key struct {
	device identity.Pin
	id     string
}
type entry struct {
	ready    chan struct{}
	session  *exchange.Session
	target   string
	cancel   context.CancelFunc
	last     time.Time
	requests int
}

type Gateway struct {
	replay      exchange.ReplayBudget
	ctx         context.Context
	cancel      context.CancelFunc
	mu          sync.Mutex
	active      map[key]*entry
	udp         map[key]*udpSession
	counts      map[identity.Pin]int
	carriers    map[identity.Pin]int
	sessions    map[key]*sessionLease
	multiplexed int
	policies    map[identity.Pin]Policy
	closed      map[key]time.Time
	workers     sync.WaitGroup
	ceiling     int // combined device limits, also used to size the HTTP/3 stream window
	budget      int // protected by mu, admission only, never evicts an active session
}

var ErrDenied = errors.New("destination denied")

func NewGateway(parent context.Context, policies map[identity.Pin]Policy) *Gateway {
	ctx, cancel := context.WithCancel(parent)
	g := &Gateway{ctx: ctx, cancel: cancel, policies: policies, carriers: make(map[identity.Pin]int), sessions: make(map[key]*sessionLease), udp: make(map[key]*udpSession), active: make(map[key]*entry), counts: make(map[identity.Pin]int), closed: make(map[key]time.Time)}
	for _, policy := range policies {
		g.ceiling = min(capacity.Max, g.ceiling+min(max(policy.Limit, 0), capacity.Max))
	}
	g.resize(capacity.Current())
	g.workers.Go(func() {
		tick := time.NewTicker(10 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-tick.C:
				g.resize(capacity.Current())
				g.expire(now)
			}
		}
	})
	return g
}

// A long-lived download must not consume the last stream needed by
// its own upload, acknowledgements or shutdown. Existing QUIC connections
// keep this ceiling even when the available memory changes.
func (g *Gateway) IncomingStreams() int {
	return 2*g.ceiling + 128
}

func (g *Gateway) resize(available int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.budget = max(1, available)
	// At most an extra 512 KiB per eight currently available session slots.
	g.replay.SetLimit(available / 8)
}

// Called with mu held after checking for an existing session.
func (g *Gateway) full(device identity.Pin, policy Policy) bool {
	return g.counts[device] >= policy.Limit || !g.fits(1, 0, 0)
}

// fits requires g.mu. Charge each Session its shared buffers once. A
// destination has one socket, bounded copy buffers and two workers. The
// 32 MiB inbox is shared by all destinations on that Session. Include
// detached Sessions because they still own buffers and can resume.
// Always enforce the configured ceiling independently of memory.
func (g *Gateway) fits(exchanges, flows, sessions int) bool {
	legacy := len(g.active) + len(g.udp) + exchanges
	streams := g.multiplexed + flows
	return legacy+streams <= g.ceiling && capacity.Fits(g.budget, legacy, streams, len(g.sessions)+sessions)
}

func (g *Gateway) Close() {
	g.mu.Lock()
	g.cancel()
	g.mu.Unlock()
	g.workers.Wait()
}
func (g *Gateway) expire(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, expiry := range g.closed {
		if !expiry.After(now) {
			delete(g.closed, k)
		}
	}
	for _, v := range g.active {
		if now.Sub(v.last) > 90*time.Second {
			v.cancel()
		}
	}
}

// Both transports can send HEAD simultaneously. Reserve the slot before
// dialing, and let either request succeed even if the other is canceled.
func (g *Gateway) start(k key, v *entry, policy Policy, ctx context.Context) {
	defer v.cancel()
	dialCtx, stop := context.WithTimeout(ctx, 8*time.Second)
	ep, err := policy.Dial(dialCtx, v.target)
	stop()
	if err == nil {
		v.session = exchange.NewSessionWithReplay(ctx, ep, &g.replay)
	}
	close(v.ready)
	if v.session != nil {
		v.session.Wait()
		v.session.Close()
	}
	g.mu.Lock()
	delete(g.active, k)
	g.counts[k.device]--
	// A delayed HEAD cannot create another downstream connection. A repeated
	// DELETE can safely acknowledge the already retired session.
	g.closed[k] = time.Now().Add(90 * time.Second)
	g.mu.Unlock()
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || (r.ProtoMajor != 2 && r.ProtoMajor != 3) {
		w.WriteHeader(403)
		return
	}
	device := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
	policy, ok := g.policies[device]
	if !ok {
		w.WriteHeader(403)
		return
	}
	if r.URL.Path == muxPath {
		g.serveSession(w, r, device, policy)
		return
	}
	if r.Method == http.MethodHead && r.URL.Path == "/packet" {
		if !policy.Web || r.Header.Get("Continuity-UDP") != "" && policy.DialUDP == nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		version := deliveryVersion
		if r.ProtoMajor == 2 {
			version = deliveryH2
		}
		stream, valid := checkDelivery(r.Header, version)
		repair := r.Header.Values(repairHeader)
		retry := len(repair) == 1 && repair[0] == retryVersion && r.ProtoMajor == 3
		if !valid || len(repair) != 0 && !retry || (stream || retry) && (len(r.Header.Values("Continuity-UDP")) != 1 || r.Header.Get("Continuity-UDP") != "1") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if stream {
			w.Header().Set(deliveryHeader, version)
		} else if retry {
			w.Header().Set(repairHeader, retryVersion)
		}
		if r.Header.Get("Continuity-Ports") == "1" {
			w.Header().Set("Continuity-Ports", "1")
			if t := policy.Extra.TCP.String(); t != "" {
				w.Header().Set("Continuity-TCP-Ports", t)
			}
			if u := policy.Extra.UDP.String(); u != "" && r.Header.Get("Continuity-UDP") == "1" && policy.DialUDP != nil {
				w.Header().Set("Continuity-UDP-Ports", u)
			}
		}
		w.Header().Set("Continuity-Packet", "1")
		if stream && r.ProtoMajor == 3 && exactOpening(r.Header) {
			w.Header().Set(openingHeader, openingVersion)
			exchange.AdvertiseStart(w.Header())
		}
		if stream && r.ProtoMajor == 2 {
			exchange.AdvertiseStart(w.Header())
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == udpPath {
		g.serveH2UDP(w, r, device, policy)
		return
	}
	if r.Method == http.MethodConnect {
		g.serveUDP(w, r, device, policy)
		return
	}
	id, suffix, part := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if len(id) != 32 {
		w.WriteHeader(400)
		return
	}
	if _, err := hex.DecodeString(id); err != nil {
		w.WriteHeader(400)
		return
	}
	// Only the authenticated owner of an existing ID may abandon it. An
	// abort can never create an entry or count as successful completion.
	abort := part && suffix == "abort" && r.Method == http.MethodPost
	if abort && (r.ContentLength != 0 || r.URL.RawQuery != "") {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	opening := !part && (r.Method == "HEAD" || exchange.IsStart(r))
	target := r.Header.Get("Exchange-Target")
	if len(target) > 300 || (!opening && target != "") {
		w.WriteHeader(400)
		return
	}
	k := key{device, id}
	g.mu.Lock()
	v := g.active[k]
	code := 0
	switch {
	case g.ctx.Err() != nil:
		code = 503
	case !g.closed[k].IsZero():
		code = 410
		if abort || !part && r.Method == "DELETE" {
			code = 204
		}
	case v == nil && !opening:
		code = 404
	case v == nil:
		if g.full(device, policy) || len(g.closed) >= 16384 {
			code = 429
			break
		}
		ctx, cancel := context.WithCancel(g.ctx)
		v = &entry{ready: make(chan struct{}), target: target, cancel: cancel}
		g.active[k] = v
		g.counts[device]++
		g.workers.Go(func() { g.start(k, v, policy, ctx) })
	case abort:
		g.mu.Unlock()
		v.cancel()
		w.WriteHeader(http.StatusNoContent)
		return
	case opening && target != v.target:
		code = 409
	case v.requests >= 40:
		code = 429
	}
	if code != 0 {
		g.mu.Unlock()
		w.WriteHeader(code)
		return
	}
	v.last = time.Now()
	v.requests++
	g.mu.Unlock()
	defer func() { g.mu.Lock(); v.requests--; g.mu.Unlock() }()
	select {
	case <-r.Context().Done():
		return
	case <-v.ready:
	}
	if v.session == nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	if opening {
		w.Header().Set("Exchange-Abort", "1")
		if target != "" {
			w.Header().Set("Exchange-Connected", "1")
		}
	}
	v.session.ServeHTTP(w, r)
}
