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
	p := c.paths[path]
	cursor := c.received.Load()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+p.Address+"/"+c.id+"/flow"+partKey(cursor), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Cache-Control", "no-store")
	timer := c.watchRequest(path, fast, cancel, initial && fast && first == nil && cursor == 0)
	defer timer.pause()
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
		res, err = p.Transport.RoundTrip(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
	}
	if !validFlow(res) {
		return errRejected
	}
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
	var previous time.Time
	if automatic && c.PreferH2 && first != nil && first.trialRTT > 0 {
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
		if _, err := io.ReadFull(body, buf[:size]); err != nil {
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
		if creditDue(pos-uint64(size), pos, c.confirmed.Load()) {
			if c.TraceDownload {
				clock.begin(&c.timings.credit)
			}
			select {
			case updates <- pos:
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
		if slow && c.SlowSwitches() == 0 && c.canMove(path) {
			return errSlow
		}
		timer.advance(automatic && size >= 4096 && rate.trickleWindows >= 2 && c.hedgeWins.Load() == 0)
		if automatic && c.PreferH2 && size >= 4096 && rate.bytes == 0 {
			if rate.windows == 1 && rate.previous >= 1200*time.Millisecond {
				timer.compareThroughput(rate.previous)
			} else if rate.estimate >= time.Second {
				timer.compareThroughput(rate.estimate)
			}
		}
	}
}

// Credit receipts can lag local delivery by more than one base window.
// In that case acknowledge every other boundary, keeping the same four
// workers. A 512 KiB boundary is always acknowledged, even as the pending
// amount crosses the threshold in either direction.
func creditDue(before, pos, confirmed uint64) bool {
	step := uint64(ackStep)
	if pos > flowCredit && pos-flowCredit > confirmed {
		step *= 2
	}
	return pos/step != before/step
}

func (c *Client) downloadFlow(parent context.Context, ep Endpoint) error {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	updates := make(chan uint64, flowCredit/ackStep)
	// Do not serialize four independent credits behind a single RTT.
	for range flowCredit / ackStep {
		go c.acknowledge(ctx, updates, cancel)
	}
	buf := make([]byte, pageSize)
	var failures error
	var tried attempts
	path := c.Active()
	first := c.first
	if first != nil {
		path = first.path
	}
	var history resumeHistory
	nextHedge := uint64(1) // require a committed prefix
	for initial := true; ; initial = false {
		before := c.received.Load()
		race := frameRace{parent: ctx, minCursor: nextHedge, history: &history}
		err := c.receive(ctx, path, ep, updates, buf, tried == 0, initial, first, &race)
		first = nil
		if win := race.winner; win != nil {
			if ctx.Err() != nil || errors.Is(err, errRejected) {
				win.cancel()
				win.response.Body.Close()
			} else {
				if win.path == path^2 && c.usesOpening(path) {
					c.opening.transport.WithdrawOpening()
				}
				// The winner has staged a frame but has not delivered it.
				nextHedge = race.minCursor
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
		if err == errSlow {
			// The entire frame is committed. The replacement GET supplies the
			// cursor. Keep active unchanged until the new stream is verified.
			c.slowSwitches.Add(1)
			c.noteSlow(path)
			tried = 0
			path ^= 1
			continue
		}
		if err == errRotate {
			path = c.Active()
			failures = nil
			tried = 0
			continue
		}
		// Each newly delivered prefix establishes a new recovery point.
		if c.received.Load() != before {
			failures = nil
			tried = 0
		}
		failures = errors.Join(failures, err)
		tried |= race.spent
		next, ok := c.retry(path, &tried)
		if !ok {
			return failures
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
				stop(err)
				return
			}
			c.confirmCredit(pos)
		}
	}
}
