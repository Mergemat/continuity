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

// Both opening and recovery send at most two serial CONNECT requests.
// Opening retries share an ID. Resume retries advance the epoch even
// when the preceding response is lost. Rejections are always final.
func (p *udpPool) openSession(parent context.Context, c ClientConfig, previous *udpLink, stats *udpStats) (*udpLink, error) {
	ctx, cancel := context.WithTimeout(parent, 6*time.Second)
	defer cancel()
	primary, other := c.Remote, c.AlternateRemote
	handle := "new"
	var epoch uint64
	var opening [2]string
	if previous == nil {
		p.mu.Lock()
		if other != "" && (p.preferred == other || p.preferred == "" && !p.warm(primary) && p.warm(other)) {
			primary, other = other, primary
		}
		p.mu.Unlock()
		var nonce [16]byte
		rand.Read(nonce[:])
		id := hex.EncodeToString(nonce[:])
		opening = [2]string{id + ".0", id + ".1"}
	} else {
		if other != "" && previous.remote == primary {
			primary, other = other, primary
		}
		handle, epoch = previous.handle, previous.epoch+1
	}
	if p.ordered && p.pinned != nil {
		return p.openRecords(ctx, primary, other, handle, epoch, opening, previous, stats)
	}
	path, remote, err := p.choose(ctx, primary, other)
	// Retain the recovery window for a short outage affecting both IP
	// families. No CONNECT has been sent if both handshakes timed out.
	if previous != nil && errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		if other != "" {
			primary, other = other, primary
		}
		path, remote, err = p.choose(ctx, primary, other)
	}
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
		stats.openRetry = true
		stats.retryCause = udpFailure(err)
	} else {
		epoch++
	}
	if other == "" || remote == other {
		other = primary
	}
	retry, end := context.WithTimeout(ctx, 3*time.Second)
	defer end()
	replacement, err := p.acquire(retry, other)
	if err != nil {
		return nil, err
	}
	return p.attach(retry, replacement, other, handle, epoch, opening[1])
}

func udpProbeTimeout(path *udpTransport) time.Duration {
	s := path.conn.ConnectionStats()
	return min(4*time.Second, max(550*time.Millisecond, 4*s.SmoothedRTT+8*s.MeanDeviation))
}
