package relay

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"
)

// Stagger only the two transport handshakes. A handshake allocates no
// association on the gateway. Only the winner sends a CONNECT request.
const udpHeadStart = 100 * time.Millisecond

func (p *udpPool) choose(ctx context.Context, primary, other string) (*udpTransport, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	if other == "" {
		path, err := p.acquire(ctx, primary)
		return path, primary, err
	}
	first, err := p.begin(primary)
	if err != nil {
		return nil, "", err
	}
	defer p.release(primary, first, true)
	// Avoid allocating a timer for an already established connection.
	select {
	case <-first.ready:
	default:
		timer := time.NewTimer(udpHeadStart)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case <-first.ready:
		case <-timer.C:
			return p.race(ctx, first, primary, other)
		}
	}
	if first.err == nil || errors.Is(first.err, ErrDenied) {
		return first, primary, first.err
	}
	path, e := p.acquire(ctx, other)
	return path, other, e
}

func (p *udpPool) race(ctx context.Context, first *udpTransport, primary, other string) (*udpTransport, string, error) {
	second, err := p.begin(other)
	if err != nil {
		return nil, "", err
	}
	defer p.release(other, second, true)
	select {
	case <-ctx.Done():
		return nil, "", ctx.Err()
	case <-first.ready:
		if first.err == nil || errors.Is(first.err, ErrDenied) {
			return first, primary, first.err
		}
		path, e := second.wait(ctx)
		return path, other, e
	case <-second.ready:
		if second.err == nil || errors.Is(second.err, ErrDenied) {
			return second, other, second.err
		}
		path, e := first.wait(ctx)
		return path, primary, e
	}
}

// A failed connection can be on the only reachable family. Give a new
// handshake there one probe interval after the other family's head start.
// If both are still unavailable, retry that address first on a fresh dial.
// This consumes the remaining setup time without spending a CONNECT.
func (p *udpPool) sessionPath(ctx context.Context, primary, other string, previous *udpLink, stats *udpStats) (*udpTransport, string, error) {
	if previous != nil && other != "" {
		probe, stop := context.WithTimeout(ctx, udpHeadStart+udpProbeTimeout(previous.path))
		path, remote, err := p.choose(probe, primary, other)
		stop()
		if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			return path, remote, err
		}
		primary, other = other, primary
	}
	path, remote, err := p.choose(ctx, primary, other)
	// Cold flows can join a pooled handshake just before its own timeout.
	// Give them the same bounded redial as a resume. The parent deadline
	// and both CONNECT attempt numbers stay unchanged.
	if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		if previous == nil && stats != nil {
			stats.openRetry = true
			stats.retryCause = udpFailure(err)
		}
		if other != "" {
			primary, other = other, primary
		}
		return p.choose(ctx, primary, other)
	}
	return path, remote, err
}

// The controller publishes only checked Natives for the same device and
// grant. A preference change can reverse the two configured addresses.
func (p *udpPool) published(c ClientConfig) (*Native, error) {
	n := p.current()
	if n == nil {
		return nil, context.Canceled
	}
	q := n.udp
	if !n.managed || !n.config.UDP || n.grant.Load() == nil || q == nil || !q.ordered || q.pinned == nil || q.pinned != n.pool ||
		q.cfg == nil || q.cfg != n.tls || q.device != n.config.Interface || q.repair || q.retry ||
		c.Identity != n.config.Identity || c.ServerCertificate != n.config.ServerCertificate {
		return nil, ErrDenied
	}
	if !(c.Remote == n.config.Remote && c.AlternateRemote == n.config.AlternateRemote ||
		c.Remote == n.config.AlternateRemote && c.AlternateRemote == n.config.Remote) {
		return nil, ErrDenied
	}
	return n, nil
}

// A new uplink has its own authenticated preference, even on recovery.
func (p *udpPool) initialRoute(c ClientConfig) (primary, other string, h2 bool) {
	primary, other = c.Remote, c.AlternateRemote
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopLending()
	if other != "" && (p.preferred == other || p.preferred == "" && !p.warm(primary) && p.warm(other)) {
		primary, other = other, primary
	}
	return primary, other, p.preferH2
}

// Both opening and recovery send at most two serial CONNECT requests.
// Opening retries share an ID. Resume retries advance the epoch even
// when the preceding response is lost. Rejections are always final.
func (p *udpPool) openSession(parent context.Context, c ClientConfig, previous *udpLink, stats *udpStats) (*udpLink, error) {
	ctx, cancel := context.WithTimeout(parent, 6*time.Second)
	defer cancel()
	if p.current != nil && p.ordered && p.pinned != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := p.published(c)
		if err != nil {
			return nil, err
		}
		p, c = n.udp, n.config
	}
	primary, other := c.Remote, c.AlternateRemote
	handle := "new"
	var epoch uint64
	var opening [2]string
	moved := previous != nil && p.current != nil && previous.pool != p
	if previous == nil || moved {
		primary, other, _ = p.initialRoute(c)
	}
	if previous == nil {
		var nonce [16]byte
		rand.Read(nonce[:])
		id := hex.EncodeToString(nonce[:])
		opening = [2]string{id + ".0", id + ".1"}
	} else {
		if !moved && other != "" && previous.remote == primary {
			primary, other = other, primary
		}
		handle, epoch = previous.handle, previous.epoch+1
	}
	if p.ordered && p.pinned != nil {
		c.Remote, c.AlternateRemote = primary, other
		return p.openRecords(ctx, c, handle, epoch, opening, previous, stats)
	}
	path, remote, err := p.sessionPath(ctx, primary, other, previous, stats)
	if err != nil {
		return nil, err
	}
	attempt, stop := context.WithTimeout(ctx, min(3*time.Second, udpProbeTimeout(path)))
	l, err := p.attach(attempt, path, remote, handle, epoch, opening[0])
	stop()
	if err == nil || errors.Is(err, ErrDenied) || ctx.Err() != nil {
		return l, err
	}
	p.retire(remote, path)
	if previous == nil {
		if stats != nil {
			stats.openRetry = true
			stats.retryCause = udpFailure(err)
		}
	} else {
		epoch++
	}
	// Prefer the other family, but allow a fresh handshake on the failed
	// address if it is the only one reachable. Only the winner retries CONNECT.
	if other != "" && remote == primary {
		primary, other = other, primary
	}
	retry, end := context.WithTimeout(ctx, 3*time.Second)
	defer end()
	replacement, remote, err := p.choose(retry, primary, other)
	if err != nil {
		return nil, err
	}
	return p.attach(retry, replacement, remote, handle, epoch, opening[1])
}

func udpProbeTimeout(path *udpTransport) time.Duration {
	s := path.conn.ConnectionStats()
	return min(4*time.Second, max(550*time.Millisecond, 4*s.SmoothedRTT+8*s.MeanDeviation))
}
