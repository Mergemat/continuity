package exchange

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"time"
)

var errSlow = errors.New("slow download")
var errRotate = errors.New("renew download")

// Streaming reports the download mode negotiated during session opening.
func (c *Client) Streaming() bool {
	return c.streaming.Load()
}

// A response may outlive the ordinary request timeout. Bound the time
// without progress, pausing the network watchdog during local writes.
func (c *Client) receive(ctx context.Context, path int, ep Endpoint, updates chan<- uint64, buf []byte, fast, initial bool, first *firstStream, race *frameRace) error {
	var staged int
	if first != nil {
		staged = first.staged
		defer first.response.Body.Close()
		defer first.cancel()
	}
	if c.lost[path].Load() {
		return io.ErrClosedPipe
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-ctx.Done():
		case <-c.drops[path]:
			cancel()
		}
	}()
	p := c.route(path)
	cursor := c.received.Load()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+p.Address+"/"+c.id+"/flow"+partKey(cursor), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Cache-Control", "no-store")
	// A retired spare leaves one ordinary authenticated carrier
	// in reserve at the same cursor. Use the normal stall limit
	// for the intervening alternative, not the final request.
	timer := c.watchRequest(path, fast || race != nil && race.reserved, cancel, initial && fast && first == nil && cursor == 0)
	if race != nil && race.returned {
		timer.markReturn()
	}
	var closeBody io.ReadCloser
	defer func() {
		// Closing a body can itself block. Only time spent waiting for
		// the response can qualify the next recovery attempt.
		if timer.pause() && race != nil {
			race.timedOut = race.winner == nil
		}
		if closeBody != nil {
			closeBody.Close()
		}
	}()
	var res *http.Response
	var resumeStart time.Time
	if first != nil {
		res = first.response
		stop := context.AfterFunc(ctx, first.cancel)
		defer stop()
	} else {
		if !fast && c.TraceDownload {
			resumeStart = time.Now()
		}
		c.attempts.Add(1)
		if !fast && cursor > 0 && race != nil {
			res, race.reattached, err = c.recoverRoute(race.parent, path, req, cancel, 0)
			if race.reattached != nil {
				return nil
			}
		} else {
			res, err = p.Transport.RoundTrip(req)
		}
		if err != nil {
			return err
		}
		closeBody = res.Body
	}
	if !validFlow(res) {
		return errRejected
	}
	resuming := first == nil && !fast && cursor > 0 && c.PreferH2 && path%2 == 1 && res.ProtoMajor == 2
	// A pre-opened trial has already confirmed its requested cursor.
	// The incumbent may have delivered more while that GET was in flight.
	if first == nil {
		c.confirmCredit(cursor)
	}
	if !fast || c.SlowSwitches() > 0 {
		c.active.Store(int32(path))
	}
	if fast {
		timer.enableRecovery(race)
	}
	timer.progress()
	body := &progressReader{Reader: res.Body, timer: timer, framed: true}
	var header [4]byte
	var rate pace
	// Each replacement has its own pace window. The first data frame
	// primes the sample without charging its recovery time.
	automatic := c.History != nil && c.SlowDownloadKbps == 0
	var winner *liveWinner
	adopt := false
	var previous time.Time
	if automatic && c.PreferH2 && first != nil && first.trialRTT > 0 {
		// Send the first new delivery receipt without waiting for another
		// 256 KiB boundary. The incumbent may have already crossed one.
		if res.ProtoMajor == 2 {
			adopt = true
			c.preview.Store(&previewCredit{path: path, after: c.received.Load()})
			defer c.preview.Store(nil)
		}
		winner = c.History.beginWinner(path)
		defer c.History.withdraw(winner)
	}
	measure := automatic || c.SlowDownloadKbps > 0 && c.SlowSwitches() == 0
	var start time.Time
	var clock flowClock
	if c.TraceDownload {
		defer clock.finish()
	}
	for {
		if c.TraceDownload {
			clock.begin(&c.timings.frame)
		}
		if measure {
			start = time.Now()
		}
		if _, err := io.ReadFull(body, header[:]); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		size := binary.BigEndian.Uint32(header[:])
		if c.TraceDownload && (size == 0 || size > pageSize) {
			clock.finish()
		}
		switch size {
		case endFrame:
			timer.pause()
			if err := ep.CloseWrite(); err != nil {
				return errors.Join(errRejected, err)
			}
			return nil
		case rotateFrame:
			return errRotate
		case 0:
			if c.TraceDownload {
				c.timings.heartbeats.Add(1)
			}
			timer.progress()
			rate = pace{}
			if winner != nil {
				c.History.withdraw(winner)
				winner = nil
			}
			continue
		}
		if size > pageSize {
			return errRejected
		}
		if n, err := io.ReadFull(body, buf[:size]); err != nil {
			if race != nil {
				race.partial = n > 0
			}
			return err
		}
		timer.pause()
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		// trialFrames emits the staged suffix in whole frames before
		// the live body. It may prime the pace tracker, but its reads
		// from memory never count toward a network sample.
		var slow bool
		if staged > 0 {
			staged -= int(size)
			rate.started = rate.started || size >= 4096
		} else if measure {
			slow = rate.observe(int(size), time.Since(start), c.SlowDownloadKbps)
			if first != nil && first.rollbackAfter > 0 && size >= 4096 && rate.bytes == 0 {
				// Ignore staged bytes. Only fresh network reads after committing a
				// complete page can justify returning to the original transport.
				slow = rate.estimate > first.rollbackAfter
			}
		}
		var arrived time.Time
		if winner != nil && size >= 4096 && rate.windows > 0 && rate.bytes == 0 {
			arrived = time.Now()
		}
		if c.TraceDownload {
			clock.finish()
			if !resumeStart.IsZero() {
				c.recordResume(path, resumeStart)
				resumeStart = time.Time{}
			}
			clock.begin(&c.timings.write)
		}
		if err := writePart(ep, buf[:size]); err != nil {
			// A failed local write may have partially succeeded. Never replay it.
			return errors.Join(errRejected, err)
		}
		if c.TraceDownload {
			clock.finish()
		}
		// Retain completed windows on both sides of a transport change.
		// Durable history still requires the upload and DELETE to succeed.
		if automatic && size >= 4096 && rate.windows >= 2 && rate.bytes == 0 {
			c.samples[path] = rate.sample()
		}
		if !arrived.IsZero() {
			// Require a full fresh window plus the preceding frame
			// within one RTT, including any local backpressure.
			deadline := previous.Add(first.trialRTT)
			if rate.windows >= 2 && deadline.After(c.samples[path].at) && c.Active() == path {
				c.History.mu.Lock()
				winner.until = deadline
				c.History.mu.Unlock()
			}
			previous = arrived
		}
		pos := c.received.Add(uint64(size))
		if resuming {
			c.resumedFrame[path/2].Store(pos)
			resuming = false
		}
		if adopt || creditDue(pos-uint64(size), pos, c.confirmed.Load()) {
			adopt = false
			if c.TraceDownload {
				clock.begin(&c.timings.credit)
			}
			select {
			case updates <- pos:
				c.queuedCredit.Store(pos)
				if c.TraceDownload {
					clock.finish()
				}
			case <-ctx.Done():
				return context.Cause(ctx)
			}
		}
		if !fast {
			timer.enableRecovery(race)
			fast = true
		}
		if slow && c.SlowSwitches() == 0 {
			// A receipt can already have moved the active index to QUIC
			// while this slower HTTP/2 body remains open.
			peer := path ^ 1
			if c.canMove(path) || first != nil && first.rollbackAfter > 0 &&
				c.Active() == peer && c.usable(peer) && c.ready[peer].Load() && c.negotiated[peer].Load() {
				return errSlow
			}
		}
		bulk := automatic && size >= 4096
		timer.advance(bulk && rate.trickleWindows >= 2 && c.hedgeWins.Load() == 0,
			bulk && rate.burst && rate.wait < fastWindow)
		if automatic && c.PreferH2 && size >= 4096 {
			if window := rate.comparisonWindow(); window > 0 {
				timer.compareThroughput(window)
			}
		}
	}
}

// When receipts lag by more than a base window, retain the initial
// 512 KiB spacing through 1.5 MiB. Thereafter four 384 KiB steps cover
// the expanded ring without adding workers. Both schedules acknowledge
// the transition. The 256 and 384 KiB grids meet every 768 KiB, so even
// changing schedules cannot strand a full 1 MiB ring.
func creditDue(before, pos, confirmed uint64) bool {
	step := uint64(ackStep)
	if pos > flowCredit && pos-flowCredit > confirmed {
		if pos <= expandedCredit {
			step *= 2
		} else {
			step = expandedCredit / (flowCredit / ackStep)
		}
	}
	return pos/step != before/step
}

func (c *Client) downloadFlow(parent context.Context, ep Endpoint) error {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	if c.uplink != nil {
		defer c.moveWait.wake(true)
	}
	updates := make(chan uint64, flowCredit/ackStep)
	// Do not serialize four independent credits behind a single RTT.
	for range flowCredit / ackStep {
		go c.acknowledge(ctx, updates, cancel)
	}
	buf := make([]byte, pageSize)
	var failures error
	var tried attempts
	fallback := -1
	withdrawn := false
	path := c.Active()
	first := c.first
	if first != nil {
		path = first.path
	}
	var history resumeHistory
	var moved, lastQUIC, lastH2, returning bool
	nextHedge := uint64(1) // require a committed prefix
	for initial := true; ; initial = false {
		before := c.received.Load()
		race := frameRace{
			parent: ctx, minCursor: nextHedge, history: &history,
			reserved: fallback >= 0 && c.usable(fallback) && c.compatible(fallback),
			returned: returning,
		}
		// Evidence for the final retry applies only to the immediately
		// following request. A new uplink or hedge invalidates it.
		afterQUIC, afterH2 := lastQUIC, lastH2
		lastQUIC, lastH2, returning = false, false, false
		var retryBy time.Time
		if tried != 0 && (c.uplink != nil || len(c.paths) == 4 && c.PreferH2) && first == nil {
			retryBy = time.Now().Add(c.timeout)
		}
		fresh := moved
		moved = false
		err := c.receive(ctx, path, ep, updates, buf, tried == 0, initial, first, &race)
		if err != nil && path%2 == 1 {
			c.resumedFrame[path/2].Store(0)
		}
		first = nil
		if win := race.reattached; win != nil {
			c.adoptFamily(win.path)
			fallback = -1
			path, first = win.path, win
			tried |= repeated
			continue
		}
		if win := race.winner; win != nil {
			if ctx.Err() != nil || errors.Is(err, errRejected) {
				win.cancel()
				win.response.Body.Close()
			} else {
				if win.path == path^2 && c.usesOpening(path) {
					c.opening.transport.WithdrawOpening()
				}
				// The winner has staged a frame but has not delivered it.
				// A speed comparison can win while HTTP/2 is healthy.
				// Only remember silence followed by successful delivery.
				lastH2 = race.silentPair && path == 1 && win.path == 0 && win.trialRTT == 0 &&
					c.provenPair(c.received.Load()-before)
				nextHedge = race.minCursor
				fallback = -1
				tried = 1 << path
				path, first = win.path, win
				failures = nil
				continue
			}
		}
		if race.trialStop != nil {
			race.trialStop()
		}
		if race.stop != nil {
			race.stop()
			// A losing overlap spends the budget, even across retries
			// and lease renewals. Only the winning branch above rearms it.
			nextHedge = 0
		}
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if errors.Is(err, errRejected) {
			return err
		}
		// A verified uplink was published before the former sockets
		// closed. Resume this exact session at its last local write.
		// The replacement address may never have worked at startup.
		if u, j := c.changed(); u != nil && u != c.attached.Load() {
			first, err = c.reattach(ctx, u, j)
			if err != nil {
				return err
			}
			// A fresh verified uplink still has its ordinary response
			// retry if the first frame is incomplete.
			fallback, path, tried, failures = -1, first.path, 0, nil
			moved = true
			continue
		}
		// Until the first complete frame, the newly authenticated route
		// is stronger evidence than an address from the previous network.
		// Allow one retry on it, under the ordinary per-cursor budget.
		if fresh && tried == 0 && c.received.Load() == before && err != errSlow && err != errRotate && c.usable(path) {
			moved = race.stop == nil && (race.timedOut || uplinkLoss(err))
			tried = repeated
			c.retries.Add(1)
			c.redials.Add(1)
			failures = err
			continue
		}
		if err == errSlow {
			fallback = -1
			// The entire frame is committed. The replacement GET supplies the
			// cursor. Keep active unchanged until the new stream is verified.
			c.slowSwitches.Add(1)
			if c.SlowDownloadKbps != 0 {
				c.noteSlow(path)
			}
			tried = 0
			path ^= 1
			continue
		}
		if err == errRotate {
			// Renewal on the same carrier preserves its frame deadline,
			// but never grants another attempt.
			fallback = -1
			next := c.Active()
			returning = race.returned && next == path
			path = next
			if !race.returned || c.received.Load() != before {
				failures = nil
				tried = 0
			}
			continue
		}
		// Each newly delivered prefix establishes a new recovery point.
		if c.received.Load() != before {
			fallback = -1
			failures = nil
			tried = 0
		}
		failures = errors.Join(failures, err)
		tried |= race.spent
		// This flow used a separately qualified standby connection.
		// Retire it only for this flow. Keep the original carrier as a
		// last choice at the same cursor, ahead of any untried address.
		if tr, ok := c.paths[path].Transport.(interface{ WithdrawResume() bool }); !withdrawn && ok && tr.WithdrawResume() {
			withdrawn = true
			fallback = path
		}
		if tried == 0 && fallback < 0 && c.retirePendingHead(ctx, path) {
			c.opening.transport.WithdrawOpening()
			first, err = c.resumeFamily(ctx, path^1, time.Now().Add(c.timeout), 0)
			if err != nil {
				return errors.Join(failures, err)
			}
			path = first.path
			c.adoptFamily(path)
			tried = repeated
			continue
		}
		next, ok := c.retry(path, &tried)
		// Both stream watchdogs must have expired at the same cursor.
		// Spend the existing spare-carrier fallback at most once per
		// download. Never reopen the destination or replay an upload.
		if !withdrawn && race.timedOut {
			delivered := c.received.Load() - before
			pair := ok && c.provenPair(delivered)
			lastQUIC = pair && path == 0 && next == 1
			lastH2 = pair && path == 1 && next == 0
			// Both paths have stalled after delivering data. Use the
			// pool's recovery connection for the existing HTTP/2 retry.
			if afterH2 && lastQUIC {
				c.useRecoveryHTTP2(next)
			}
			// A silent HTTP/2 reserve already spent the same retry in
			// parallel. Both paths still have to expire at this cursor.
			expiredReserve := path == 0 && race.silentPair && race.spent == 1<<1 &&
				c.originalPool() && c.provenPair(delivered)
			expiredRetry := afterQUIC && path == 1 && delivered == 0 && c.ready[0].Load() && c.negotiated[0].Load()
			// H2 delivered a prefix before stalling. The H3 replay received
			// authenticated payload but timed out before finishing its first
			// frame. A silent or rejected H3 never qualifies. Spend the same
			// fallback at this exact cursor on the original verified H2 address.
			partialRetry := afterH2 && path == 0 && race.partial && delivered == 0 && c.originalPool() &&
				c.usable(1) && c.ready[1].Load() && c.negotiated[1].Load()
			if !ok && partialRetry {
				fallback, withdrawn, returning = 1, true, true
			} else if !ok && (expiredReserve || expiredRetry) {
				fallback, withdrawn, returning = 0, true, true
			}
		}
		if !ok && fallback >= 0 && c.usable(fallback) && c.compatible(fallback) {
			c.retries.Add(1)
			c.redials.Add(1)
			c.restored.Store(int32(fallback + 1))
			next, ok = fallback, true
		}
		if !ok {
			if j, ok := c.lateFamily(path, err, retryBy); ok && before == c.received.Load() {
				first, err = c.resumeFamily(ctx, j, retryBy, 0)
				if err == nil {
					c.adoptFamily(j)
					tried |= repeated
					path = j
					continue
				}
				failures = errors.Join(failures, err)
			} else if fresh && tried == repeated && before > 0 && before == c.received.Load() && uplinkLoss(err) {
				// Spend the existing wait for a network change on one
				// authenticated peer, without extending the retry deadline.
				if limit := time.Now().Add(uplinkGrace); limit.Before(retryBy) {
					retryBy = limit
				}
				win, cause := c.proveUplinkPeer(ctx, path, retryBy)
				if win != nil {
					c.adoptFamily(win.path)
					path, first = win.path, win
					continue
				}
				if errors.Is(cause, errRejected) {
					return cause
				}
				if ctx.Err() != nil {
					return context.Cause(ctx)
				}
			}
			if u, j := c.awaitUplink(ctx, c.attached.Load(), err, retryBy); u != nil {
				first, err = c.reattach(ctx, u, j)
				if err != nil {
					return err
				}
				fallback, path, tried, failures = -1, first.path, 0, nil
				moved = true
				continue
			}
			return failures
		}
		if next == path && race.timedOut && tried&repeated != 0 {
			c.recoverHTTP2(path)
		}
		if next == fallback {
			fallback = -1
		}
		path = next
	}
}

// Local delivery alone does not release the gateway's replay window.
// Only validated responses to a cumulative POST or a cursor GET do.
func (c *Client) confirmCredit(pos uint64) {
	for prev := c.confirmed.Load(); pos > prev; prev = c.confirmed.Load() {
		if c.confirmed.CompareAndSwap(prev, pos) {
			return
		}
	}
}

// A single credit update never needs to wait for an earlier one,
// and a resumed GET carries the latest position even if that POST was lost.
func (c *Client) acknowledge(ctx context.Context, updates <-chan uint64, stop context.CancelCauseFunc) {
	for {
		select {
		case <-ctx.Done():
			return
		case pos := <-updates:
			if c.confirmed.Load() >= pos {
				continue
			}
			if _, _, err := c.doWithCredit(ctx, "POST", "/flow"+partKey(pos), nil, pos); err != nil {
				// A newer cumulative POST can be in flight while a delayed
				// response to an older one times out. Keep the newer worker
				// responsible for failure. Never infer confirmation from a send.
				if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) &&
					!errors.Is(err, errRejected) && c.queuedCredit.Load() > pos {
					continue
				}
				stop(err)
				return
			}
			c.confirmCredit(pos)
		}
	}
}
