package relay

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
)

const (
	defaultCoverHost = "www.apple.com"
	defaultCoverDest = "www.apple.com:443"

	stealthReplayWindow = 120 * time.Second
	stealthMaxPeek      = 16384
	stealthPeekTimeout  = 5 * time.Second
	stealthCoverDial    = 3 * time.Second
	stealthMaxPeeks     = 256
)

// ClientTLSDialer allows an embedding client (such as Celare with uTLS Chrome
// fingerprinting) to establish the camouflaged TLS 1.3 connection while
// returning an ExportKeyingMaterial function for Flow/3 UDP mux key derivation.
type ClientTLSDialer func(ctx context.Context, raw net.Conn, cfg *tls.Config, gatewayPin identity.Pin, coverSNI, gatewayIP string) (conn net.Conn, ekm func(label string, context []byte, length int) ([]byte, error), err error)

var (
	clientTLSDialerMu sync.RWMutex
	clientTLSDialer   ClientTLSDialer
)

// SetClientTLSDialer registers an optional TLS dialer (e.g. uTLS Chrome) used
// by Flow clients for TCP handshake fingerprinting. Passing nil restores Go's
// standard crypto/tls client.
func SetClientTLSDialer(fn ClientTLSDialer) {
	clientTLSDialerMu.Lock()
	clientTLSDialer = fn
	clientTLSDialerMu.Unlock()
}

func getClientTLSDialer() ClientTLSDialer {
	clientTLSDialerMu.RLock()
	fn := clientTLSDialer
	clientTLSDialerMu.RUnlock()
	return fn
}

// StealthSessionID computes a uniformly random-looking 32-byte TLS 1.3
// ClientHello SessionID bound to gatewayPin, clientRandom, and the current
// Unix timestamp. An active prober without gatewayPin cannot forge it, and
// a captured ClientHello cannot be replayed past the replay cache/window.
func StealthSessionID(gatewayPin identity.Pin, clientRandom []byte, now time.Time) [32]byte {
	var out [32]byte
	if len(clientRandom) != 32 {
		return out
	}
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(now.Unix()))

	maskMAC := hmac.New(sha256.New, gatewayPin[:])
	maskMAC.Write([]byte("continuity-flow-ts-mask-v1"))
	maskMAC.Write(clientRandom)
	tsMask := maskMAC.Sum(nil)
	for i := range 8 {
		out[i] = tsBuf[i] ^ tsMask[i]
	}

	authMAC := hmac.New(sha256.New, gatewayPin[:])
	authMAC.Write([]byte("continuity-flow-auth-v1"))
	authMAC.Write(clientRandom)
	authMAC.Write(tsBuf[:])
	copy(out[8:32], authMAC.Sum(nil)[:24])
	return out
}

// stealthRand feeds Go's crypto/tls makeClientHello:
//   - Call 1 (32 bytes): genuine crypto/rand clientRandom
//   - Call 2 (32 bytes): StealthSessionID(gatewayPin, clientRandom, now)
//   - Call 3+:           genuine crypto/rand
//
// Because crypto/tls itself places the returned SessionID into hello.sessionId
// before hashing the ClientHello transcript, both client and server agree on
// the exact handshake transcript with zero external dependencies.
type stealthRand struct {
	mu           sync.Mutex
	pin          identity.Pin
	step         int
	clientRandom [32]byte
}

func newStealthRand(pin identity.Pin) io.Reader {
	return &stealthRand{pin: pin}
}

func (r *stealthRand) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch r.step {
	case 0:
		if len(p) == 32 {
			n, err := io.ReadFull(rand.Reader, r.clientRandom[:])
			if err != nil {
				return n, err
			}
			copy(p, r.clientRandom[:])
			r.step = 1
			return 32, nil
		}
	case 1:
		if len(p) == 32 {
			sid := StealthSessionID(r.pin, r.clientRandom[:], time.Now())
			copy(p, sid[:])
			r.step = 2
			return 32, nil
		}
		r.step = 2
	}
	return rand.Reader.Read(p)
}

type stealthReplayCache struct {
	mu   sync.Mutex
	seen map[[32]byte]time.Time
}

func newStealthReplayCache() *stealthReplayCache {
	return &stealthReplayCache{seen: make(map[[32]byte]time.Time)}
}

func (c *stealthReplayCache) verify(pin identity.Pin, clientRandom, sessionID []byte, now time.Time) bool {
	if len(clientRandom) != 32 || len(sessionID) != 32 {
		return false
	}
	maskMAC := hmac.New(sha256.New, pin[:])
	maskMAC.Write([]byte("continuity-flow-ts-mask-v1"))
	maskMAC.Write(clientRandom)
	tsMask := maskMAC.Sum(nil)

	var tsBuf [8]byte
	for i := range 8 {
		tsBuf[i] = sessionID[i] ^ tsMask[i]
	}
	ts := int64(binary.BigEndian.Uint64(tsBuf[:]))
	diff := now.Unix() - ts
	if diff < 0 {
		diff = -diff
	}
	if time.Duration(diff)*time.Second > stealthReplayWindow {
		return false
	}

	authMAC := hmac.New(sha256.New, pin[:])
	authMAC.Write([]byte("continuity-flow-auth-v1"))
	authMAC.Write(clientRandom)
	authMAC.Write(tsBuf[:])
	if !hmac.Equal(sessionID[8:32], authMAC.Sum(nil)[:24]) {
		return false
	}

	var key [32]byte
	copy(key[:], clientRandom)
	c.mu.Lock()
	defer c.mu.Unlock()
	if exp, dup := c.seen[key]; dup && now.Before(exp) {
		return false
	}
	if len(c.seen) >= 1024 {
		for k, exp := range c.seen {
			if !now.Before(exp) {
				delete(c.seen, k)
			}
		}
		if len(c.seen) >= 4096 {
			clear(c.seen)
		}
	}
	c.seen[key] = now.Add(stealthReplayWindow)
	return true
}

// peekClientHello reads the first TLS record from c (or whatever non-TLS bytes
// arrive first) and extracts ClientHello.Random and 32-byte SessionID if present.
func peekClientHello(c net.Conn) (raw []byte, clientRandom, sessionID []byte, ok bool) {
	_ = c.SetReadDeadline(time.Now().Add(stealthPeekTimeout))
	defer c.SetReadDeadline(time.Time{})

	var hdr [5]byte
	n, err := io.ReadFull(c, hdr[:])
	if n == 0 {
		return nil, nil, nil, false
	}
	if err != nil {
		return hdr[:n], nil, nil, false
	}
	// TLS Handshake record (0x16), major version 0x03.
	if hdr[0] != 0x16 || hdr[1] != 0x03 {
		return hdr[:], nil, nil, false
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen < 42 || recLen > stealthMaxPeek {
		return hdr[:], nil, nil, false
	}
	raw = make([]byte, 5+recLen)
	copy(raw[:5], hdr[:])
	rn, rerr := io.ReadFull(c, raw[5:])
	raw = raw[:5+rn]
	if rerr != nil {
		return raw, nil, nil, false
	}
	body := raw[5:]
	// HandshakeType ClientHello (0x01), 3-byte length, 2-byte version, 32-byte random, 1-byte sidLen.
	if body[0] != 0x01 || len(body) < 4+2+32+1+32 {
		return raw, nil, nil, false
	}
	clientRandom = body[6:38]
	sidLen := int(body[38])
	if sidLen != 32 || len(body) < 39+32 {
		return raw, nil, nil, false
	}
	sessionID = body[39:71]
	return raw, clientRandom, sessionID, true
}

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

// stealthListener sits in front of http.Server.ServeTLS.
// Authenticated Flow clients are handed to TLS/HTTP2 cleanly; every other TCP
// connection (active probers, scanners, browsers, replayed ClientHellos) is
// transparently proxied verbatim to coverDest (e.g. www.apple.com:443).
type stealthListener struct {
	inner     net.Listener
	pin       identity.Pin
	coverDest string
	replay    *stealthReplayCache
	ctx       context.Context
	cancel    context.CancelFunc
	accepted  chan net.Conn
	sem       chan struct{}
	closeOnce sync.Once
	closed    chan struct{}
}

func newStealthListener(parent context.Context, inner net.Listener, pin identity.Pin, coverDest string) *stealthListener {
	ctx, cancel := context.WithCancel(parent)
	l := &stealthListener{
		inner:     inner,
		pin:       pin,
		coverDest: coverDest,
		replay:    newStealthReplayCache(),
		ctx:       ctx,
		cancel:    cancel,
		accepted:  make(chan net.Conn, 128),
		sem:       make(chan struct{}, stealthMaxPeeks),
		closed:    make(chan struct{}),
	}
	go l.loop()
	return l
}

func (l *stealthListener) loop() {
	defer close(l.closed)
	for {
		c, err := l.inner.Accept()
		if err != nil {
			return
		}
		select {
		case l.sem <- struct{}{}:
			go l.dispatch(c)
		default:
			c.Close()
		}
	}
}

func (l *stealthListener) dispatch(c net.Conn) {
	raw, clientRandom, sessionID, ok := peekClientHello(c)
	<-l.sem
	if len(raw) == 0 {
		c.Close()
		return
	}
	if ok && l.replay.verify(l.pin, clientRandom, sessionID, time.Now()) {
		wrapped := &prefixConn{Conn: c, prefix: raw}
		select {
		case l.accepted <- wrapped:
		case <-l.ctx.Done():
			c.Close()
		}
		return
	}
	// Unauthenticated connection or replay -> transparently proxy to real cover site!
	l.proxyCover(c, raw)
}

func (l *stealthListener) proxyCover(client net.Conn, peeked []byte) {
	defer client.Close()
	if l.coverDest == "" {
		return
	}
	dialCtx, cancel := context.WithTimeout(l.ctx, stealthCoverDial)
	cover, err := new(net.Dialer).DialContext(dialCtx, "tcp", l.coverDest)
	cancel()
	if err != nil {
		return
	}
	defer cover.Close()
	_ = cover.SetWriteDeadline(time.Now().Add(stealthPeekTimeout))
	if _, err := io.Copy(cover, bytes.NewReader(peeked)); err != nil {
		return
	}
	_ = cover.SetWriteDeadline(time.Time{})

	stop := context.AfterFunc(l.ctx, func() {
		client.Close()
		cover.Close()
	})
	defer stop()

	done := make(chan struct{}, 1)
	go func() {
		_, _ = io.Copy(cover, client)
		if cw, ok := cover.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	_, _ = io.Copy(client, cover)
	if cw, ok := client.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	<-done
}

func (l *stealthListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.accepted:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	case <-l.ctx.Done():
		return nil, errors.New("listener closed")
	}
}

func (l *stealthListener) Close() error {
	l.closeOnce.Do(func() {
		l.cancel()
		_ = l.inner.Close()
	})
	return nil
}

func (l *stealthListener) Addr() net.Addr { return l.inner.Addr() }
