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

	// RTT estimation (RFC 9002) plus fast EWMA for responsive queue detection.
	srtt        time.Duration
	fastRTT     time.Duration
	rttvar      time.Duration
	latestRTT   time.Duration
	minRTT      time.Duration
	minRTTStamp time.Time
	hasRTT      bool

	// Delivery rate tracking (BBR) + first-flight exact arrival-span tracking
	// so cold-start transfers discover true bottleneck bandwidth in Round 1
	// instead of dividing by RTT + drainTime.
	deliveredBytes      uint64
	deliveredTime       time.Time
	firstSentTime       time.Time
	appLimited          uint64 // non-zero: deliveredBytes target to exit app-limited state
	flightOriginDel     uint64 // deliveredBytes when current idle-start flight began
	flightFirstAckAt    time.Time
	flightFirstAckSent  time.Time
	flightFirstAckBytes uint64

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
	// lossRate tracks physical link loss (including FEC-recovered drops) for FEC calibration;
	// unrecLossRate tracks only unrecovered drops that escaped FEC and required retransmission.
	lossWindow          [256]bool // true = physically lost, false = received directly
	lossIdx             int
	lossCount           int
	lossFilled          int
	lossRate            float64
	unrecWindow         [256]bool // true = unrecovered (retransmitted), false = delivered (direct or FEC)
	unrecIdx            int
	unrecCount          int
	unrecFilled         int
	unrecLossRate       float64
	inflightCap         int // soft cap set only on severe congestive loss
	lastCongestionRound uint64
	lastCongestionAt    time.Time

	// Token-bucket burst pacer.
	pacingRate float64 // bytes/sec (total wire rate including FEC parity)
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
	ccInitialPackets = 128   // ~174 KiB initial flight: fast ramp on 100-200+ Mbps without flooding slow/policed links
	ccMinPackets     = 8     // ~11 KiB floor lets slow/policed links (1-5 Mbps) avoid multi-second bufferbloat
	ccMaxPackets     = 16384 // ~22 MiB at 1360B MTU -> 1+ Gbps @ 175ms RTT

	ccStartupGainLow  = 2.25 // fast ramp at low measured bw
	ccStartupGainHigh = 1.50 // smooth ramp near bottleneck avoids queue-overflow cliff drops
	ccStartupCwndGain = 2.50 // keep cwnd above Startup pacingGain so cwnd never stalls Startup
	ccCruiseGain      = 1.03 // hold 100% of bottleneck wire rate without queue runaway
	ccCruiseCwndGain  = 2.00
	ccDrainGain       = 0.85 // gentle drain trims Startup queue in 1 RTT without starving throughput
	ccProbeDownGain   = 0.88

	ccInitialRate = 12 * 1024 * 1024  // 12 MB/s (96 Mbps) initial pacing rate
	ccMinRate     = 64 * 1024         // 64 KB/s (512 Kbps) floor adapts cleanly to throttled/policed ISP links
	ccMaxRate     = 250 * 1024 * 1024 // 250 MB/s (2 Gbps) ceiling
)

func newMuxCC(mtu int, now time.Time) *muxCC {
	if mtu <= 0 {
		mtu = muxSafePayload
	}
	cc := &muxCC{
		mtu:         mtu,
		state:       ccStartup,
		probeUpGain: 1.25,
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

// onParitySent deducts FEC parity bytes from the wire pacer token bucket so
// parity + data never overshoot the bottleneck and trigger queue tail-drops.
func (c *muxCC) onParitySent(now time.Time, size int) {
	c.refill(now)
	c.tokens -= float64(size)
	if c.tokens < -float64(32*c.mtu) {
		c.tokens = -float64(32 * c.mtu)
	}
}

// onPacketSent updates inflight accounting and pacer tokens.
func (c *muxCC) onPacketSent(now time.Time, size int, ackEliciting bool) (deliveredAtSend uint64, deliveredTimeAtSend, firstSentTimeAtSend time.Time, isAppLimited bool) {
	if !ackEliciting {
		return 0, time.Time{}, time.Time{}, false
	}
	if c.bytesInFly == 0 {
		c.firstSentTime = now
		c.deliveredTime = now
		c.flightOriginDel = c.deliveredBytes
		c.flightFirstAckAt = time.Time{}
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
	if c.lossFilled >= 8 {
		c.lossRate = float64(c.lossCount) / float64(c.lossFilled)
	} else {
		c.lossRate = 0
	}
}

func (c *muxCC) recordUnrecOutcome(lost bool) {
	if c.unrecFilled < len(c.unrecWindow) {
		c.unrecFilled++
	} else if c.unrecWindow[c.unrecIdx] {
		c.unrecCount--
	}
	c.unrecWindow[c.unrecIdx] = lost
	if lost {
		c.unrecCount++
	}
	c.unrecIdx = (c.unrecIdx + 1) % len(c.unrecWindow)
	if c.unrecFilled >= 16 {
		c.unrecLossRate = float64(c.unrecCount) / float64(c.unrecFilled)
	} else {
		c.unrecLossRate = 0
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
		c.fastRTT = sample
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
	c.fastRTT = (3*c.fastRTT + adjusted) / 4
}

// onAckBatch processes a batch of newly acknowledged packets and any packets
// declared lost during the same ACK event.
// deliveredWireBytes accounts for total wire-equivalent bytes delivered (including
// each FEC-protected packet's proportional parity share) so maxBw measures true
// physical link capacity regardless of active FEC (K, P).
// rawAcked/rawLost track physical delivery vs physical loss (including FEC-recovered drops)
// so FEC stays accurately calibrated; unrecLost tracks only packets that escaped FEC and
// required retransmission so FEC-recovered ISP drops never trigger congestion collapse.
func (c *muxCC) onAckBatch(now time.Time, ackedBytes, deliveredWireBytes, rawAcked, lostBytes, rawLost, unrecLost int, bestSample *sentPacket, rttSample, ackDelay time.Duration) {
	if rttSample > 0 {
		c.updateRTT(now, rttSample, ackDelay)
	}

	c.bytesInFly -= ackedBytes + lostBytes
	if c.bytesInFly < 0 {
		c.bytesInFly = 0
	}

	for range rawAcked {
		c.recordOutcome(false)
	}
	for range rawLost {
		c.recordOutcome(true)
	}
	deliveredCount := rawAcked + max(0, rawLost-unrecLost)
	for range deliveredCount {
		c.recordUnrecOutcome(false)
	}
	for range unrecLost {
		c.recordUnrecOutcome(true)
	}

	if deliveredWireBytes > 0 {
		c.deliveredBytes += uint64(deliveredWireBytes)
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

		// First-flight exact delivery-rate sampling: for packets sent from idle
		// before the first ACK returned (deliveredTimeAtSend == firstSentAtSend),
		// standard BBR's ackElapsed includes a full RTT in the denominator,
		// under-measuring Round-1 bandwidth by 3-5x on high-RTT paths. Using the
		// arrival span since the flight's first ACK (bounded below by sendElapsed
		// to stay immune to ACK compression) discovers true bottleneck capacity
		// in Round 1!
		if bestSample.deliveredTimeAtSend.Equal(bestSample.firstSentAtSend) && bestSample.deliveredAtSend == c.flightOriginDel {
			if c.flightFirstAckAt.IsZero() {
				c.flightFirstAckAt = now
				c.flightFirstAckSent = bestSample.sentAt
				c.flightFirstAckBytes = c.deliveredBytes
			} else if c.deliveredBytes > c.flightFirstAckBytes {
				fDel := c.deliveredBytes - c.flightFirstAckBytes
				fSend := bestSample.sentAt.Sub(c.flightFirstAckSent)
				fAck := now.Sub(c.flightFirstAckAt)
				fInt := max(fSend, fAck)
				if fInt >= 10*time.Millisecond && fDel >= uint64(32*c.mtu) {
					delivered = fDel
					interval = fInt
				}
			}
		}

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

	c.updateState(now, roundStarted, currentRate, unrecLost > 0)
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

func (c *muxCC) fastQueueDelay() time.Duration {
	if !c.hasRTT || c.minRTT <= 0 {
		return 0
	}
	q := c.fastRTT - c.minRTT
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

func (c *muxCC) updateState(now time.Time, roundStarted bool, currentRate float64, hadUnrecLoss bool) {
	qDelay := c.queueDelay()
	// Only treat loss as congestive when real unrecovered loss (past FEC) AND
	// queue delay occur together, or unrecovered loss exceeds 35% (a policer or
	// shallow-buffer bottleneck drop). Random ISP drops recovered by FEC or
	// low-qDelay jitter must NEVER collapse throughput or abort Startup!
	hardCongestion := hadUnrecLoss && c.unrecFilled >= 16 &&
		((c.unrecLossRate >= 0.25 && qDelay > max(40*time.Millisecond, c.minRTT/2)) || c.unrecLossRate >= 0.35)

	if hardCongestion {
		// Gate congestion cuts to at most once per RTT/round so a burst of ACKs
		// within one RTT cannot compound maxBw straight to the floor.
		cooldown := max(c.minRTT, 50*time.Millisecond)
		if c.lastCongestionAt.IsZero() || (c.roundCount > c.lastCongestionRound && now.Sub(c.lastCongestionAt) >= cooldown) {
			c.lastCongestionRound = c.roundCount
			c.lastCongestionAt = now
			targetBw := currentRate
			if targetBw <= 0 && c.maxBw > 0 {
				targetBw = c.maxBw * 0.75
			} else if c.maxBw > 0 {
				// Converge quickly when a policer caps delivery far below maxBw,
				// without collapsing on a brief jitter dip.
				targetBw = max(targetBw, c.maxBw*0.50)
				targetBw = min(targetBw, c.maxBw*0.85)
			}
			if targetBw > 0 {
				c.resetBwTo(now, targetBw)
			}
			c.inflightCap = max(c.minCwnd(), int(float64(c.bdp())*1.5))
		}
		if (c.state == ccStartup && (c.roundCount >= 2 || c.unrecLossRate >= 0.35)) || c.state == ccProbeUp {
			c.state = ccProbeDown
			c.cycleRound = c.roundCount
			c.cycleStamp = now
			c.probeUpGain = 1.25
		}
		return
	}

	// Clear soft inflight cap once queue clears or unrecovered loss moderates.
	if c.inflightCap > 0 && (c.unrecLossRate < 0.20 || qDelay < 30*time.Millisecond) {
		c.inflightCap = 0
	}

	switch c.state {
	case ccStartup:
		// Queue-aware Startup exit (HyStart/BBRv3): once we've measured real
		// bandwidth for >= 2 rounds and fast queue delay builds substantially,
		// we have found the bottleneck — drain immediately instead of dumping
		// excess packets into a full router queue and causing burst tail-drops.
		fq := c.fastQueueDelay()
		if c.roundCount >= 2 && c.maxBw > 0 && fq > max(25*time.Millisecond, c.minRTT/4) {
			c.state = ccDrain
			c.cycleRound = c.roundCount
			c.cycleStamp = now
			return
		}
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
			if c.startupFullCnt >= 2 {
				if c.bytesInFly > c.bdp()*5/4 && fq > 15*time.Millisecond {
					c.state = ccDrain
				} else {
					c.state = ccProbeBW
					c.cycleRound = c.roundCount
					c.cycleStamp = now
				}
			}
		}

	case ccDrain:
		if c.bytesInFly <= c.bdp()*5/4 || c.fastQueueDelay() < 20*time.Millisecond || (roundStarted && c.roundCount > c.cycleRound) {
			c.state = ccProbeBW
			c.cycleRound = c.roundCount
			c.cycleStamp = now
		}

	case ccProbeBW:
		// Probe upward every 5 rounds (or 600ms) when queue delay is low
		// (BBRv3 cadence: discovers newly available bandwidth without
		// periodically overflowing shallow router buffers).
		if c.fastQueueDelay() < max(30*time.Millisecond, c.minRTT/3) && (c.roundCount >= c.cycleRound+5 || now.Sub(c.cycleStamp) >= 600*time.Millisecond) {
			c.state = ccProbeUp
			c.probeUpStart = now
			c.cycleRound = c.roundCount
			c.cycleStamp = now
			c.startupFullBw = c.maxBw
		}

	case ccProbeUp:
		// Probe up for 1 full round (>= 1 minRTT), stopping immediately if queue builds.
		fq := c.fastQueueDelay()
		if fq > max(35*time.Millisecond, c.minRTT/3) {
			c.probeUpGain = 1.25
			c.state = ccProbeDown
			c.cycleRound = c.roundCount
			c.cycleStamp = now
			return
		}
		if roundStarted && (c.roundCount > c.cycleRound) && (!c.hasRTT || now.Sub(c.probeUpStart) >= c.minRTT) {
			if c.maxBw > c.startupFullBw*1.10 && fq < max(25*time.Millisecond, c.minRTT/4) {
				c.probeUpGain = min(1.50, c.probeUpGain*1.15)
				c.startupFullBw = c.maxBw
				c.cycleRound = c.roundCount
				c.probeUpStart = now
			} else {
				c.probeUpGain = 1.25
				if fq > max(20*time.Millisecond, c.minRTT/4) {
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
		// Taper Startup overshoot as fast queue delay rises so we hit 100% of
		// the bottleneck without overflowing router buffers.
		fq := c.fastQueueDelay()
		if c.hasRTT && c.maxBw > 0 {
			if fq >= max(25*time.Millisecond, c.minRTT/4) {
				return 1.00
			}
			if fq >= max(12*time.Millisecond, c.minRTT/8) {
				return 1.25
			}
		}
		// Smooth monotonic taper from 2.25x (<= 32 Mbps) down to 1.50x (>= 96 Mbps)
		// so pacingRate never drops backwards as maxBw grows.
		const loBw = 4 * 1024 * 1024  // 32 Mbps
		const hiBw = 12 * 1024 * 1024 // 96 Mbps
		if c.maxBw <= loBw {
			return ccStartupGainLow
		}
		if c.maxBw >= hiBw {
			return ccStartupGainHigh
		}
		frac := (c.maxBw - loBw) / (hiBw - loBw)
		return ccStartupGainLow - frac*(ccStartupGainLow-ccStartupGainHigh)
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
	// maxBw already measures physical wire capacity (via wireSize on delivered
	// packets), and parity packets draw from the same wire token bucket, so
	// maxBw * pacingGain directly targets the exact physical bottleneck rate.
	rate := c.maxBw * c.pacingGain()

	// Loss-compensated pacing for modest unrecovered random drops in steady-state:
	// when random ISP drops escape FEC WITHOUT queue buildup or policer congestion,
	// scale wire rate by 1/(1-unrecLoss) so retransmissions never erode delivered
	// goodput. Never amplify rate when unrecovered loss signals a policer/queue drop!
	if c.state != ccStartup && c.inflightCap == 0 && c.unrecLossRate > 0.005 && c.unrecLossRate < 0.25 {
		qDelay := c.queueDelay()
		if !c.hasRTT || qDelay < max(40*time.Millisecond, c.minRTT/2) {
			rate /= (1.0 - c.unrecLossRate)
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
	// Under low-qDelay random loss (not policer congestion), widen cwnd
	// proportionally to 1/(1-loss) so FEC blocks and retransmissions fit cleanly.
	effLoss := max(c.unrecLossRate, c.lossRate*0.5)
	if c.inflightCap == 0 && c.unrecLossRate < 0.25 && effLoss > 0.02 && effLoss < 0.40 && c.queueDelay() < max(60*time.Millisecond, c.minRTT*3/4) {
		gain /= (1.0 - min(effLoss, 0.35))
	}
	w := int(float64(c.bdp()) * gain)
	if c.state == ccStartup && c.inflightCap == 0 {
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
		// Scale burst allowance to ~2ms of pacingRate (min 4 packets for slow/shallow
		// policed links, max 64 packets so Go timer granularity never caps 100-1000 Mbps).
		maxBurst := max(float64(4*c.mtu), min(float64(64*c.mtu), c.pacingRate*0.002))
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
