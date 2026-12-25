package relay

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/Mergemat/continuity/internal/capacity"
	"github.com/Mergemat/continuity/internal/flowwire"
	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/ports"
)

var ErrDenied = errors.New("flow denied")

type Device struct {
	Certificate string `json:"certificate"`
	UDP         bool   `json:"udp,omitempty"`
	TCPPorts    string `json:"tcp_ports,omitempty"`
	UDPPorts    string `json:"udp_ports,omitempty"`
	Limit       int    `json:"limit,omitempty"`
}

type ServerConfig struct {
	Downloads bool     `json:"downloads,omitempty"`
	Datagrams bool     `json:"datagrams,omitempty"`
	Listen    string   `json:"listen"`
	Identity  string   `json:"identity"`
	CoverDest string   `json:"cover_dest,omitempty"`
	Devices   []Device `json:"devices"`
}

type policy struct {
	UDP   bool
	Extra ports.Grant
	limit int
}

type dialFunc func(context.Context, netip.AddrPort, bool) (io.ReadWriteCloser, error)
type gateway struct {
	mux       *muxHub
	ctx       context.Context
	devices   map[identity.Pin]policy
	dial      dialFunc
	mu        sync.Mutex
	perDevice map[identity.Pin]int
	active    int
	budget    int
	sampled   time.Time
}

type connectionKey struct{}
type connection struct {
	lifetime context.Context
	offer    sync.Once
	cover    *flowwire.Cover
	queue    *backlog
}

func Serve(ctx context.Context, c ServerConfig) error {
	addr, err := netip.ParseAddrPort(c.Listen)
	if err != nil || addr.Port() == 0 || addr.Addr().Is4In6() || addr.Addr().IsMulticast() {
		return errors.New("expected an IP and port to listen on")
	}
	if len(c.Devices) == 0 {
		return errors.New("no devices configured")
	}
	files := make([]string, len(c.Devices))
	for i, d := range c.Devices {
		files[i] = d.Certificate
	}
	cfg, pins, err := identity.Load(c.Identity, files, true)
	if err != nil {
		return err
	}
	devices := map[identity.Pin]policy{}
	for i, d := range c.Devices {
		if d.Limit < 0 || d.Limit > capacity.Max || !d.UDP && d.UDPPorts != "" {
			return errors.New("invalid device limits or UDP policy")
		}
		if d.Limit == 0 {
			d.Limit = capacity.Max
		}
		extra, err := ports.Parse(d.TCPPorts, d.UDPPorts)
		if err != nil {
			return err
		}
		devices[pins[i]] = policy{d.UDP, extra, d.Limit}
	}
	lc := net.ListenConfig{Control: configureSocket}
	conn, err := lc.Listen(ctx, "tcp", addr.String())
	if err != nil {
		return err
	}
	defer conn.Close()
	var hub *muxHub
	if c.Datagrams || c.Downloads {
		socket, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
		if err != nil {
			return err
		}
		defer socket.Close()
		tuneUDPSocket(socket)
		hub = &muxHub{socket: socket}
	}
	var listener net.Listener = gatewayListener{conn}
	coverDest := c.CoverDest
	if coverDest == "" {
		coverDest = defaultCoverDest
	}
	if coverDest != "none" && len(cfg.Certificates) > 0 && len(cfg.Certificates[0].Certificate) > 0 {
		gwPin := identity.Pin(sha256.Sum256(cfg.Certificates[0].Certificate[0]))
		listener = newStealthListener(ctx, listener, gwPin, coverDest)
	}
	return serveGateway(ctx, cfg, listener, devices, dialDestination, hub)
}

func dialDestination(ctx context.Context, dst netip.AddrPort, udp bool) (io.ReadWriteCloser, error) {
	protocol := "tcp"
	if udp {
		protocol = "udp"
	}
	conn, err := new(net.Dialer).DialContext(ctx, protocol, dst.String())
	if err != nil {
		return nil, err
	}
	if udp {
		return idleDatagram{conn}, nil
	}
	tuneTCPSocket(conn)
	return idleTCP{conn.(*net.TCPConn)}, nil
}

func serveGateway(ctx context.Context, cfg *tls.Config, conn net.Listener, devices map[identity.Pin]policy, dial dialFunc, hub *muxHub) error {
	if hub != nil {
		go hub.serve()
	}
	g := &gateway{ctx: ctx, mux: hub, devices: devices, dial: dial, perDevice: map[identity.Pin]int{}}
	tlsConfig := cfg.Clone()
	tlsConfig.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	var sessions sync.Map // net.Conn -> context.CancelFunc
	server := &http.Server{Handler: g, Protocols: protocols, TLSConfig: tlsConfig,
		ReadHeaderTimeout: 8 * time.Second, IdleTimeout: 3 * time.Minute, MaxHeaderBytes: 8192,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:          capacity.Max + 1,
			MaxReceiveBufferPerStream:     8 << 20,
			MaxReceiveBufferPerConnection: 32 << 20,
			WriteByteTimeout:              15 * time.Second,
		},
		ErrorLog: log.New(io.Discard, "", 0),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			lifetime, cancel := context.WithCancel(g.ctx)
			sessions.Store(c, cancel)
			return context.WithValue(ctx, connectionKey{}, &connection{lifetime: lifetime, cover: flowwire.NewCover(), queue: newBacklog(sendQueue(c))})
		}, ConnState: func(c net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				if cancel, ok := sessions.LoadAndDelete(c); ok {
					cancel.(context.CancelFunc)()
				}
			}
		}}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	defer server.Close()
	err := server.ServeTLS(conn, "", "")
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) != 1 || r.URL.Path != flowPath {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	id := identity.Pin(sha256.Sum256(r.TLS.PeerCertificates[0].Raw))
	p, ok := g.devices[id]
	if !ok {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	g.serveFlow(w, r, id, p)
}

func (g *gateway) admit(id identity.Pin, p policy, dst netip.AddrPort, udp bool) (func(context.Context) (io.ReadWriteCloser, error), func()) {
	if !allowed(dst, udp, p.UDP, p.Extra) {
		return nil, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if time.Since(g.sampled) > 2*time.Second {
		g.budget = capacity.Current()
		g.sampled = time.Now()
	}
	if g.ctx.Err() != nil || g.perDevice[id] >= p.limit || g.active >= g.budget {
		return nil, nil
	}
	g.perDevice[id]++
	g.active++
	return func(ctx context.Context) (io.ReadWriteCloser, error) { return g.dial(ctx, dst, udp) }, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.active--
		g.perDevice[id]--
	}
}

func (g *gateway) muxAccept(device identity.Pin, p policy) muxAcceptFunc {
	return func(sessionCtx context.Context, st *muxStream, dst netip.AddrPort, udp bool) bool {
		dial, release := g.admit(device, p, dst, udp)
		if dial == nil {
			return false
		}
		ctx, cancel := context.WithCancel(sessionCtx)
		st.mu.Lock()
		st.cancelFn = cancel
		st.mu.Unlock()
		go func() {
			defer release()
			defer cancel()
			defer st.Close()
			setup, done := context.WithTimeout(ctx, 8*time.Second)
			local, err := dial(setup)
			done()
			if err != nil {
				return
			}
			defer local.Close()
			_ = bridgeMuxStream(ctx, st, local, udp)
		}()
		return true
	}
}
