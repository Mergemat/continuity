package relay

import (
	"time"
)

// muxCC implements a BBRv3-inspired, loss-compensated congestion controller
// tuned for high-speed VPN links (both clean fiber and lossy/reordered ISP/Wi-Fi paths).
//
// Key design choices vs Flow/2:
//  1. Never cuts rate on ordinary RTT jitter (>6-12ms) or modest non-congestive loss (<20%).
//  2. Estimates true bottleneck delivery rate via QUIC/BBR windowed max-filter (app-limited aware).
//  3. Applies Hysteria-style loss-compensated pacing (1 / (1 - loss)) when queue delay is low.
//  4. Starts fast (initial cwnd 80 packets, 2.89x Startup gain) and scales up to 22 MiB inflight (1+ Gbps).
//  5. Token-bucket burst pacer avoids Go timer-granularity ceilings at 100-1000+ Mbps.
type muxCC struct {
	mtu int

	// RTT estimation (RFC 9002).
	srtt        time.Duration
	rttvar      time.Duration
	latestRTT   time.Duration
	minRTT      time.Duration
	minRTTStamp time.Time
	hasRTT      bool

	// Delivery rate tracking (BBR).
	deliveredBytes uint64
	deliveredTime  time.Time
	firstSentTime  time.Time
	appLimited     uint64 // non-zero: deliveredBytes target to exit app-limited state

	// Round counter (incremented each time a packet sent at/after roundStart is ACKed).
	roundCount uint64
	roundEnd   uint64 // deliveredBytes at which current round completes

	// Max-bandwidth sliding window (last 10 rounds, min 2 seconds).
	bwSamples [10]bwSample
	maxBw     float64 // bytes per second

	// BBR state machine.
	state          ccState
	startupFullCnt int
	startupFullBw  float64
	probeUpGain    float64
	probeUpStart   time.Time
	cycleStamp     time.Time
	cycleRound     uint64

	// Loss tracking over recent packets (sliding window).
	lossWindow          [256]bool // true = lost, false = acked
	lossIdx             int
	lossCount           int
	lossFilled          int
	lossRate            float64
	inflightCap         int // soft cap set only on severe congestive loss
	lastCongestionRound uint64
	lastCongestionAt    time.Time

	// Token-bucket burst pacer.
	pacingRate float64 // bytes/sec
	tokens     float64
	lastRefill time.Time
	bytesInFly int
}

type bwSample struct {
	bw    float64
	round uint64
	at    time.Time
}

type ccState uint8

const (
	ccStartup ccState = iota
	ccDrain
	ccProbeBW
	ccProbeUp
	ccProbeDown
)

const (
	ccInitialPackets = 96
	ccMinPackets     = 32
	ccMaxPackets     = 16384 // ~22 MiB at 1360B MTU -> 1+ Gbps @ 175ms RTT

	ccStartupGainLow  = 2.00 // fast ramp below 50 Mbps without 3x policer overshoot
	ccStartupGainHigh = 1.50 // smooth ramp above 50 Mbps
	ccStartupCwndGain = 2.00
	ccCruiseGain      = 1.05
	ccCruiseCwndGain  = 2.00
	ccDrainGain       = 0.80
	ccProbeDownGain   = 0.85

	ccInitialRate = 30 * 1024 * 1024  // 30 MB/s (240 Mbps) initial smooth burst rate
	ccMinRate     = 2 * 1024 * 1024   // 2 MB/s (16 Mbps) floor prevents collapse under random ISP drops
	ccMaxRate     = 250 * 1024 * 1024 // 250 MB/s (2 Gbps) ceiling
)

func newMuxCC(mtu int, now time.Time) *muxCC {
	if mtu <= 0 {
		mtu = muxSafePayload
	}
	cc := &muxCC{
		mtu:         mtu,
		state:       ccStartup,
		probeUpGain: 1.35,
		pacingRate:  ccInitialRate,
		tokens:      float64(16 * mtu),
		lastRefill:  now,
		cycleStamp:  now,
		minRTTStamp: now,
	}
	return cc
}

func (c *muxCC) setMTU(mtu int) {
	if mtu >= muxSafePayload && mtu <= muxTargetPayload {
		c.mtu = mtu
	}
}

func (c *muxCC) initialCwnd() int { return ccInitialPackets * c.mtu }
func (c *muxCC) minCwnd() int     { return ccMinPackets * c.mtu }
func (c *muxCC) maxCwnd() int     { return ccMaxPackets * c.mtu }

// onPacketSent updates inflight accounting and pacer tokens.
func (c *muxCC) onPacketSent(now time.Time, size int, ackEliciting bool) (deliveredAtSend uint64, deliveredTimeAtSend, firstSentTimeAtSend time.Time, isAppLimited bool) {
	if !ackEliciting {
		return 0, time.Time{}, time.Time{}, false
	}
	if c.bytesInFly == 0 {
		c.firstSentTime = now
		c.deliveredTime = now
	}
	deliveredAtSend = c.deliveredBytes
	deliveredTimeAtSend = c.deliveredTime
	firstSentTimeAtSend = c.firstSentTime
	isAppLimited = c.appLimited > 0

	c.bytesInFly += size
	c.refill(now)
	c.tokens -= float64(size)
	if c.tokens < -float64(32*c.mtu) {
		c.tokens = -float64(32 * c.mtu)
	}
	return
}

func (c *muxCC) syncInFlight(bytes int) {
	if bytes < 0 {
		bytes = 0
	}
	c.bytesInFly = bytes
}

// markAppLimited notes that the sender has no more application data ready
// right now, so low delivery samples from this flight won't drag down maxBw.
func (c *muxCC) markAppLimited() {
	if c.bytesInFly < c.cwnd()*3/4 {
		c.appLimited = c.deliveredBytes + uint64(max(c.bytesInFly, c.mtu))
	}
}

func (c *muxCC) recordOutcome(lost bool) {
	if c.lossFilled < len(c.lossWindow) {
		c.lossFilled++
	} else if c.lossWindow[c.lossIdx] {
		c.lossCount--
	}
	c.lossWindow[c.lossIdx] = lost
	if lost {
		c.lossCount++
	}
	c.lossIdx = (c.lossIdx + 1) % len(c.lossWindow)
	if c.lossFilled >= 16 {
		c.lossRate = float64(c.lossCount) / float64(c.lossFilled)
	} else {
		c.lossRate = 0
	}
}

func (c *muxCC) updateRTT(now time.Time, sample, ackDelay time.Duration) {
	if sample <= 0 {
		return
	}
	c.latestRTT = sample
	if !c.hasRTT {
		c.hasRTT = true
		c.srtt = sample
		c.rttvar = sample / 2
		c.minRTT = sample
		c.minRTTStamp = now
		return
	}
	// Refresh minRTT immediately on lower sample, or expire after 15s so
	// permanent route changes don't leave a stale minRTT forever.
	if sample <= c.minRTT || now.Sub(c.minRTTStamp) >= 15*time.Second {
		c.minRTT = sample
		c.minRTTStamp = now
	}
	// Adjust sample by peer ACK delay only when it stays above minRTT (RFC 9002).
	adjusted := sample
	if ackDelay > 0 && ackDelay < 25*time.Millisecond && sample > c.minRTT+ackDelay {
		adjusted = sample - ackDelay
	}
	diff := c.srtt - adjusted
	if diff < 0 {
		diff = -diff
	}
	c.rttvar = (3*c.rttvar + diff) / 4
	c.srtt = (7*c.srtt + adjusted) / 8
}

// onAckBatch processes a batch of newly acknowledged packets and any packets
// declared lost during the same ACK event.
func (c *muxCC) onAckBatch(now time.Time, ackedBytes, ackedCount, lostBytes, lostCount int, bestSample *sentPacket, rttSample, ackDelay time.Duration) {
	if rttSample > 0 {
		c.updateRTT(now, rttSample, ackDelay)
	}

	c.bytesInFly -= ackedBytes + lostBytes
	if c.bytesInFly < 0 {
		c.bytesInFly = 0
	}

	for range ackedCount {
		c.recordOutcome(false)
	}
	for range lostCount {
		c.recordOutcome(true)
	}

	if ackedBytes > 0 {
		c.deliveredBytes += uint64(ackedBytes)
		if c.appLimited > 0 && c.deliveredBytes >= c.appLimited {
			c.appLimited = 0
		}
	}

	// Delivery rate sampling from the most recently sent ACKed packet (BBR exact).
	roundStarted := false
	var currentRate float64
	if bestSample != nil {
		if bestSample.deliveredAtSend >= c.roundEnd {
			c.roundCount++
			c.roundEnd = c.deliveredBytes
			roundStarted = true
		}
		delivered := c.deliveredBytes - bestSample.deliveredAtSend
		sendElapsed := bestSample.sentAt.Sub(bestSample.firstSentAtSend)
		ackElapsed := now.Sub(bestSample.deliveredTimeAtSend)
		interval := max(sendElapsed, ackElapsed)
		// Advance the delivery-rate reference point to the newly ACKed packet.
		if bestSample.sentAt.After(c.firstSentTime) {
			c.firstSentTime = bestSample.sentAt
		}
		c.deliveredTime = now
		// Require enough bytes to avoid app-limited micro-samples (like a single
		// HTTP GET) latching a tiny maxBw and throttling the first real transfer.
		if interval >= 2*time.Millisecond && delivered >= uint64(8*c.mtu) || !bestSample.isAppLimited && interval >= 15*time.Millisecond && delivered >= uint64(4*c.mtu) {
			rate := float64(delivered) * float64(time.Second) / float64(interval)
			if rate > ccMaxRate {
				rate = ccMaxRate
			}
			currentRate = rate
			if !bestSample.isAppLimited || (c.maxBw > 0 && rate >= c.maxBw) {
				c.pushBwSample(now, rate)
			}
		}
	} else if ackedBytes > 0 {
		c.deliveredTime = now
	}

	c.updateState(now, roundStarted, currentRate, lostCount > 0)
	c.updatePacingRate()
}

func (c *muxCC) pushBwSample(now time.Time, bw float64) {
	// Store in ring slot indexed by roundCount, keeping highest in this round.
	slot := int(c.roundCount % uint64(len(c.bwSamples)))
	if c.bwSamples[slot].round == c.roundCount {
		if bw > c.bwSamples[slot].bw {
			c.bwSamples[slot].bw = bw
			c.bwSamples[slot].at = now
		}
	} else {
		c.bwSamples[slot] = bwSample{bw: bw, round: c.roundCount, at: now}
	}
	// Recompute windowed max over last 10 rounds or last 3 seconds.
	var best float64
	for i := range c.bwSamples {
		s := c.bwSamples[i]
		if s.bw <= 0 {
			continue
		}
		if c.roundCount-s.round <= 10 || now.Sub(s.at) <= 3*time.Second {
			if s.bw > best {
				best = s.bw
			}
		}
	}
	if best > 0 {
		c.maxBw = best
	}
}

func (c *muxCC) resetBwTo(now time.Time, bw float64) {
	if bw < ccMinRate {
		bw = ccMinRate
	}
	clear(c.bwSamples[:])
	c.bwSamples[0] = bwSample{bw: bw, round: c.roundCount, at: now}
	c.maxBw = bw
}

func (c *muxCC) queueDelay() time.Duration {
	if !c.hasRTT || c.minRTT <= 0 {
		return 0
	}
	q := c.srtt - c.minRTT
	if q < 0 {
		return 0
	}
	return q
}

func (c *muxCC) bdp() int {
	if c.maxBw <= 0 || !c.hasRTT || c.minRTT <= 0 {
		return c.initialCwnd()
	}
	b := int(c.maxBw * c.minRTT.Seconds())
	return clampInt(b, c.minCwnd(), c.maxCwnd())
}

func (c *muxCC) updateState(now time.Time, roundStarted bool, currentRate float64, hadLoss bool) {
	qDelay := c.queueDelay()
	// Only treat loss as congestive when real queueing delay accompanies it, OR
	// extreme loss (>=60%) indicates a hard policer ceiling. Random low-qDelay
	// ISP drops (<60% with qDelay < max(60ms, 3/4 minRTT)) must NEVER collapse throughput!
	hardCongestion := hadLoss && c.lossFilled >= 32 &&
		((c.lossRate >= 0.25 && qDelay > max(60*time.Millisecond, c.minRTT*3/4)) || c.lossRate >= 0.60)

	if hardCongestion {
		// Gate congestion cuts to at most once per RTT/round so a burst of ACKs
		// within one RTT cannot compound maxBw straight to the floor.
		cooldown := max(c.minRTT, 50*time.Millisecond)
		if c.lastCongestionAt.IsZero() || (c.roundCount > c.lastCongestionRound && now.Sub(c.lastCongestionAt) >= cooldown) {
			c.lastCongestionRound = c.roundCount
			c.lastCongestionAt = now
			targetBw := currentRate
			if targetBw <= 0 && c.maxBw > 0 {
				targetBw = c.maxBw * 0.85
			} else if c.maxBw > 0 {
				targetBw = max(targetBw, c.maxBw*0.75)
				targetBw = min(targetBw, c.maxBw*0.92)
			}
			if targetBw > 0 {
				c.resetBwTo(now, targetBw)
			}
			c.inflightCap = max(c.minCwnd(), int(float64(c.bdp())*1.5))
		}
		if c.state == ccStartup || c.state == ccProbeUp {
			c.state = ccProbeDown
			c.cycleRound = c.roundCount
			c.cycleStamp = now
			c.probeUpGain = 1.25
		}
		return
	}

	// Clear soft inflight cap once queue clears or loss moderates.
	if c.inflightCap > 0 && (c.lossRate < 0.20 || qDelay < 25*time.Millisecond) {
		c.inflightCap = 0
	}

	switch c.state {
	case ccStartup:
		if !roundStarted {
			return
		}
		if c.appLimited > 0 {
			return
		}
		if c.maxBw >= c.startupFullBw*1.15 {
			c.startupFullBw = c.maxBw
			c.startupFullCnt = 0
		} else if c.maxBw > 0 {
			c.startupFullCnt++
			if c.startupFullCnt >= 3 {
				if c.bytesInFly > c.bdp()*3/2 && qDelay > 25*time.Millisecond {
					c.state = ccDrain
				} else {
					c.state = ccProbeBW
					c.cycleRound = c.roundCount
					c.cycleStamp = now
				}
			}
		}

	case ccDrain:
		if c.bytesInFly <= c.bdp() || qDelay < 15*time.Millisecond {
			c.state = ccProbeBW
			c.cycleRound = c.roundCount
			c.cycleStamp = now
		}

	case ccProbeBW:
		// Probe upward every 3 rounds (or 250ms) when queue delay is low.
		if qDelay < max(35*time.Millisecond, c.minRTT/2) && (c.roundCount >= c.cycleRound+3 || now.Sub(c.cycleStamp) >= 250*time.Millisecond) {
			c.state = ccProbeUp
			c.probeUpStart = now
			c.cycleRound = c.roundCount
			c.cycleStamp = now
			c.startupFullBw = c.maxBw
		}

	case ccProbeUp:
		// Probe up for 1 full round (>= 1 minRTT).
		if roundStarted && (c.roundCount > c.cycleRound) && (!c.hasRTT || now.Sub(c.probeUpStart) >= c.minRTT) {
			if c.maxBw > c.startupFullBw*1.10 && qDelay < max(35*time.Millisecond, c.minRTT/2) {
				c.probeUpGain = min(1.60, c.probeUpGain*1.15)
				c.startupFullBw = c.maxBw
				c.cycleRound = c.roundCount
				c.probeUpStart = now
			} else {
				c.probeUpGain = 1.25
				if qDelay > max(30*time.Millisecond, c.minRTT/2) {
					c.state = ccProbeDown
				} else {
					c.state = ccProbeBW
				}
				c.cycleRound = c.roundCount
				c.cycleStamp = now
			}
		}

	case ccProbeDown:
		if roundStarted && c.roundCount > c.cycleRound {
			c.state = ccProbeBW
			c.cycleRound = c.roundCount
			c.cycleStamp = now
		}
	}
}

func (c *muxCC) pacingGain() float64 {
	switch c.state {
	case ccStartup:
		if c.maxBw >= 6*1024*1024 { // >= ~50 Mbps
			return ccStartupGainHigh
		}
		return ccStartupGainLow
	case ccDrain:
		return ccDrainGain
	case ccProbeUp:
		return c.probeUpGain
	case ccProbeDown:
		return ccProbeDownGain
	default:
		return ccCruiseGain
	}
}

func (c *muxCC) cwndGain() float64 {
	switch c.state {
	case ccStartup:
		return ccStartupCwndGain
	case ccProbeUp:
		return max(ccCruiseCwndGain, c.probeUpGain*1.6)
	default:
		return ccCruiseCwndGain
	}
}

func (c *muxCC) updatePacingRate() {
	if c.maxBw <= 0 {
		c.pacingRate = ccInitialRate
		return
	}
	rate := c.maxBw * c.pacingGain()

	// Hysteria-style Brutal loss compensation: when random ISP drops occur
	// WITHOUT queue buildup (low qDelay), scale wire rate by 1/(1-loss)
	// (capped at 2.2x) so retransmissions never erode delivered goodput.
	if c.lossRate > 0.005 && c.lossRate < 0.60 {
		qDelay := c.queueDelay()
		if !c.hasRTT || qDelay < max(50*time.Millisecond, c.minRTT*3/4) {
			effLoss := min(c.lossRate, 0.55)
			rate /= (1.0 - effLoss)
		}
	}
	if rate < ccMinRate {
		rate = ccMinRate
	}
	if rate > ccMaxRate {
		rate = ccMaxRate
	}
	c.pacingRate = rate
}

func (c *muxCC) cwnd() int {
	if c.maxBw <= 0 || !c.hasRTT {
		return c.initialCwnd()
	}
	gain := c.cwndGain()
	// Under low-qDelay random loss, widen cwnd proportionally to 1/(1-loss) so
	// retransmissions and in-flight packets coexist without stalling the pipe.
	if c.lossRate > 0.02 && c.lossRate < 0.60 && c.queueDelay() < max(50*time.Millisecond, c.minRTT*3/4) {
		gain /= (1.0 - min(c.lossRate, 0.55))
	}
	w := int(float64(c.bdp()) * gain)
	if c.state == ccStartup {
		w = max(w, c.initialCwnd())
	}
	if c.inflightCap > 0 && w > c.inflightCap {
		w = c.inflightCap
	}
	return clampInt(w, c.minCwnd(), c.maxCwnd())
}

func (c *muxCC) canSend(size int) bool {
	return c.bytesInFly+size <= c.cwnd()
}

func (c *muxCC) refill(now time.Time) {
	if now.After(c.lastRefill) {
		dt := now.Sub(c.lastRefill).Seconds()
		c.tokens += dt * c.pacingRate
		// Allow a 1ms burst (at least 16 packets, at most 64 packets) so Go
		// timer granularity never caps throughput at 100-1000 Mbps.
		maxBurst := max(float64(16*c.mtu), min(float64(64*c.mtu), c.pacingRate*0.001))
		if c.tokens > maxBurst {
			c.tokens = maxBurst
		}
		c.lastRefill = now
	}
}

// pacingDelay returns how long to wait before sending a packet of `size` bytes.
// Returns 0 if the packet can be sent immediately.
func (c *muxCC) pacingDelay(now time.Time, size int) time.Duration {
	c.refill(now)
	if c.tokens >= 0 {
		return 0
	}
	need := -c.tokens
	// Wait at least 500µs when sleeping to avoid spinning on sub-tick timers.
	wait := time.Duration(need / c.pacingRate * float64(time.Second))
	if wait < 500*time.Microsecond {
		wait = 500 * time.Microsecond
	}
	return wait
}

// ptoDuration returns the RFC 9002 Probe Timeout with jitter headroom.
func (c *muxCC) ptoDuration(ptoCount int) time.Duration {
	var base time.Duration
	if !c.hasRTT {
		base = 250 * time.Millisecond
	} else {
		base = max(c.srtt+max(4*c.rttvar, 25*time.Millisecond)+10*time.Millisecond, c.srtt*3/2)
	}
	if base < 100*time.Millisecond {
		base = 100 * time.Millisecond
	}
	if base > 1500*time.Millisecond {
		base = 1500 * time.Millisecond
	}
	for i := 0; i < min(ptoCount, 4); i++ {
		base = min(2*time.Second, base*3/2)
	}
	return base
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
