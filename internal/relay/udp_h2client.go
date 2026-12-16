package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"
)

func setUDPResume(h http.Header, handle string, epoch uint64, opening string) {
	if handle != "" {
		h.Set(sessionHeader, handle)
	}
	if opening != "" {
		h.Set(openHeader, opening)
	}
	if epoch != 0 {
		h.Set(epochHeader, strconv.FormatUint(epoch, 10))
	}
}

// A failed HTTP/2 handshake can consume an attempt without sending the
// POST. Require positive evidence of a network failure and no assignment
// to a connection. A reused connection, a lost response or an untrusted
// certificate must never be mistaken for an unused attempt.
func watchUDPH2Dial(ctx context.Context) (context.Context, func() bool) {
	var failed, assigned atomic.Bool
	trace := &httptrace.ClientTrace{
		ConnectDone: func(_, _ string, err error) {
			if err != nil {
				failed.Store(true)
			}
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
				failed.Store(true)
			}
		},
		GotConn: func(httptrace.GotConnInfo) { assigned.Store(true) },
	}
	return httptrace.WithClientTrace(ctx, trace), func() bool { return failed.Load() && !assigned.Load() }
}

// The H2 POST is available only over a transport from this device's
// pinned, interface-bound pool. The pipe lifetime spans the whole flow.
func (p *udpPool) attachH2(ctx context.Context, remote, handle string, epoch uint64, opening string, missedDial *bool) (*udpLink, error) {
	if !p.ordered || p.repair || p.pinned == nil {
		return nil, ErrDenied
	}
	tr, _ := p.pinned.H2Transport(remote).(*http.Transport)
	if tr == nil {
		if err := p.ctx.Err(); err != nil {
			return nil, err
		}
		return nil, ErrDenied
	}
	r, err := http.NewRequest(http.MethodPost, "https://"+remote+udpPath, nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set(deliveryHeader, deliveryH2)
	r.Header.Set("Content-Type", "application/octet-stream")
	r.Header.Set("Cache-Control", "no-store")
	setUDPResume(r.Header, handle, epoch, opening)
	life := p.ctx
	var unused func() bool
	if missedDial != nil && p.current != nil && epoch != 0 {
		life, unused = watchUDPH2Dial(life)
	}
	pipe, res, err := openH2Pipe(ctx, life, tr, r)
	if err != nil {
		if !errors.Is(err, ErrDenied) && !errors.Is(err, context.Canceled) {
			if unused != nil && unused() {
				*missedDial = true
			}
			p.pinned.RetirePacketH2(remote, tr)
		}
		return nil, err
	}
	ordered, valid := checkDelivery(res.Header, deliveryH2)
	got := res.Header.Get(sessionHeader)
	if !ordered || !valid || len(res.Header.Values(sessionHeader)) != 1 || !validHandle(got) ||
		(epoch != 0 && got != handle) || res.TLS == nil || res.TLS.Version != tls.VersionTLS13 || len(res.TLS.VerifiedChains) == 0 {
		pipe.Close()
		return nil, ErrDenied
	}
	p.mu.Lock()
	p.preferred, p.preferH2 = remote, true
	p.mu.Unlock()
	return &udpLink{pool: p, remote: remote, handle: got, epoch: epoch, h2: pipe, h2Path: tr, failed: make(chan struct{}, 1), sender: packetSender{records: &recordWriter{stream: pipe}}}, nil
}

// A warm QUIC connection can silently disappear on a network change.
// Only a lack of receive progress can shorten the first CONNECT. An ACK
// or any newer packet keeps the ordinary deadline for a slow gateway.
func watchWarmOpen(parent context.Context, wait time.Duration, progressed func() bool) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(parent)
	timer := time.AfterFunc(wait, func() {
		if !progressed() {
			cancel(context.DeadlineExceeded)
		}
	})
	return ctx, func() {
		timer.Stop()
		cancel(nil)
	}
}

// Only transport failures can try a second carrier. Never race two
// attachments. Reuse an opening ID for the one permitted initial retry
// and strictly increase the epoch for every attempt to resume.
func (p *udpPool) openRecords(ctx context.Context, cfg ClientConfig, handle string, epoch uint64, opening [2]string, previous *udpLink, stats *udpStats) (*udpLink, error) {
	primary, other := cfg.Remote, cfg.AlternateRemote
	fresh := previous == nil || p.current != nil && previous.pool != p
	p.mu.Lock()
	useH2 := p.preferH2
	// A closed HTTP/2 socket can be the only working transport. If no
	// alternate address or warm QUIC connection exists, give HTTP/2
	// the same authenticated chance as on a silent HTTP/2 outage.
	coldSingle := previous != nil && previous.h2 != nil && other == "" && !p.warm(primary)
	var warm *udpTransport
	if fresh && !useH2 && p.warm(primary) {
		warm = p.paths[primary]
	}
	p.mu.Unlock()
	if !fresh {
		// Move away from a failed carrier, preserving the socket at the
		// gateway. A single-address profile can recover this way too.
		useH2 = previous.h2 == nil
		// Only an authenticated grant from the alternate can skip
		// this check. The attachment still verifies the full response.
		if previous.h2 != nil && !previous.otherReady && (coldSingle || previous.h2Path != p.pinned.H2Transport(previous.remote)) {
			// After an H2 outage, race an authenticated check on
			// the fresh connection against H3. Do not spend the entire
			// first attempt on an unavailable QUIC handshake. Neither
			// check allocates a session or advances the epoch.
			probe, cancel := context.WithTimeout(ctx, 2*time.Second)
			_, route, err := p.pinned.CheckStreamPacket(probe, false, p)
			cancel()
			if err == nil {
				useH2 = route.H2
				if other != "" && route.Address == other {
					primary, other = other, primary
				}
			}
		}
	}
	var l *udpLink
	var err error
	var owner *Native
	var missedDial bool
	for i := range 2 {
		// A commit can interrupt an attachment after admission, or a
		// bodyless route check between attempts. Re-read the published
		// pool just before dispatch, without restarting the attempt
		// budget, opening ID, resume epoch or parent deadline.
		if p.current != nil {
			n, e := p.published(cfg)
			if e != nil {
				return nil, e
			}
			owner = n
			if n.udp != p {
				p = n.udp
				primary, other, useH2 = p.initialRoute(n.config)
			}
		}
		attempt, stop := context.WithTimeout(ctx, 3*time.Second)
		if useH2 {
			l, err = p.attachH2(attempt, primary, handle, epoch, opening[i], &missedDial)
		} else {
			var path *udpTransport
			var remote string
			path, remote, err = p.choose(attempt, primary, other)
			if err != nil {
				// No CONNECT was sent. Keep the unused attachment available
				// only for a verified successor after both carriers fail.
				missedDial = true
			} else {
				attach := attempt
				var stopWatch context.CancelFunc
				if i == 0 && path == warm {
					rx := path.conn.ConnectionStats().PacketsReceived
					attach, stopWatch = watchWarmOpen(attempt, udpProbeTimeout(path), func() bool {
						return path.conn.ConnectionStats().PacketsReceived != rx
					})
				}
				l, err = p.attach(attach, path, remote, handle, epoch, opening[i])
				if stopWatch != nil {
					stopWatch()
					if err != nil && !errors.Is(err, ErrDenied) && context.Cause(attach) == context.DeadlineExceeded {
						err = context.DeadlineExceeded
					}
				}
				if err != nil && !errors.Is(err, ErrDenied) && ctx.Err() == nil {
					p.retire(remote, path)
				}
				primary = remote
			}
		}
		stop()
		if err == nil || errors.Is(err, ErrDenied) || ctx.Err() != nil {
			return l, err
		}
		if i != 0 {
			if missedDial && previous != nil && previous.pool == p && owner != nil && owner.retired != nil && validHandle(handle) {
				return owner.resumeCutUDP(ctx, cfg, handle, epoch+1)
			}
			return nil, err
		}
		if previous == nil {
			if stats != nil {
				stats.openRetry = true
				stats.retryCause = udpFailure(err)
			}
		} else {
			epoch++
		}
		useH2 = !useH2
		if previous == nil && other != "" && p.ctx.Err() == nil {
			// A family can disappear between the packet grant and the
			// first association. Check the pinned routes before spending
			// the only remaining opening attempt. HEAD creates no session.
			probe, cancel := context.WithTimeout(ctx, time.Second)
			_, route, probeErr := p.pinned.CheckStreamPacket(probe, false, p)
			cancel()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if probeErr == nil {
				primary, other, useH2 = route.Address, "", route.H2
			}
		}
	}
	return nil, err
}

// The old interface can fail before the controller observes a network
// change. Wait without probing, using only the original recovery deadline.
// A real attachment might have lost its response. Never reuse its epoch.
func (n *Native) resumeCutUDP(ctx context.Context, cfg ClientConfig, handle string, epoch uint64) (*udpLink, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-n.retired:
	}
	next, err := n.udp.published(cfg)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if next.udp == n.udp {
		return nil, context.Canceled // final controller shutdown
	}
	q := next.udp
	primary, _, h2 := q.initialRoute(next.config)
	if !h2 {
		return q.open(ctx, next.tls, primary, handle, epoch, next.config.Interface)
	}
	attempt, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	return q.attachH2(attempt, primary, handle, epoch, "", nil)
}
