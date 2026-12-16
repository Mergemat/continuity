package exchange

import (
	"context"
	"time"
)

// WithReplayPath associates a local QUIC sender with its HTTP requests.
// The sample reports the congestion window in bytes, minimum RTT and
// smoothed RTT. It must be nonblocking. It never controls packet pacing.
func WithReplayPath(ctx context.Context, sample func() (uint64, time.Duration, time.Duration)) context.Context {
	return context.WithValue(ctx, replayPathKey{}, &replayPath{new(byte), sample})
}

type replayPathKey struct{}
type replayPath struct {
	token  *byte
	sample func() (uint64, time.Duration, time.Duration)
}

const loanSize = expandedCredit - flowCredit

func (f *flowBuffer) loans() int32 {
	return int32((len(f.pages)*pageSize - flowCredit) / loanSize)
}

// The producer is blocked on replay, yet this connection could keep
// more data in flight. Lend one 512 KiB unit per advancing receipt and
// leave at least half the shared budget for other downloads. Decline
// if the path is short or its queue is growing. A 256 KiB receipt
// in 55 ms indicates about 38 Mbps of recent delivery.
func (f *flowBuffer) growQUIC(pool *ReplayBudget, pos uint64, now time.Time, path *replayPath) bool {
	capacity := uint64(len(f.pages) * pageSize)
	if path == nil || path.sample == nil || f.sender == nil || path.token != f.sender || pos < flowCredit ||
		pos-f.base < ackStep-pageSize || f.end-f.base != capacity ||
		now.Sub(f.lastCredit) > 55*time.Millisecond || f.loans() >= pool.limit.Load()/2 {
		return false
	}
	window, base, rtt := path.sample()
	if window < flowCredit+ackStep || window <= capacity || base < 150*time.Millisecond ||
		rtt < base || rtt-base > base/20 || !pool.acquire() {
		return false
	}
	if f.probeUntil.IsZero() {
		f.probeUntil = now.Add(base)
	}

	f.resize(pos, len(f.pages)+loanSize/pageSize)
	f.lastCredit, f.previousGap, f.creditLag = now, 0, 0
	f.burst = false
	return true
}

// Smooth an expanded response over one measured RTT. QUIC remains
// responsible for packet pacing and congestion control. Do not stack
// an unbounded application wait on top of a blocked transport.
func (s *Session) replayInterval(path *replayPath) time.Duration {
	cwnd, _, rtt := path.sample()
	window := max(uint64(flowCredit), min(cwnd, uint64(len(s.flow.pages)*pageSize)))
	return min(16*time.Millisecond, min(rtt, time.Second)*pageSize/time.Duration(window))
}
