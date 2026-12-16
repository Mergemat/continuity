package exchange

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Path must use HTTPS, verify the same pinned peer, and disable redirects.
// All transports must reach the same Session.
type Path struct {
	Address   string
	Transport http.RoundTripper
}

type Client struct {
	// BlocksOnly selects the original v2 download mode for comparisons.
	BlocksOnly bool
	// SlowDownloadKbps optionally permits one mid-stream move to an
	// authenticated alternate transport after two slow receive windows.
	SlowDownloadKbps int
	History          *PathHistory
	samples          [4]bulkSample // download worker hands this to connect through done
	slowSwitches     atomic.Uint64
	negotiated       [4]atomic.Bool
	canAbort         [4]atomic.Bool
	streaming        atomic.Bool
	received         atomic.Uint64
	confirmed        atomic.Uint64 // cumulative download credit verified by the gateway
	// Stall is an optional first-attempt progress timeout. Set it before
	// Connect. It only applies when the alternate has already authenticated.
	Stall          time.Duration
	ready          [4]atomic.Bool
	stalls         atomic.Uint64
	frameTimeouts  atomic.Uint64
	replayTimeouts atomic.Uint64
	// HedgeFrames allows a reserve GET before a partial frame
	// timeout. Only a win and new local progress rearm it. Set before Connect.
	HedgeFrames bool
	// PreferH2 gives the stream transport a short tie-break window on
	// managed pairs ordered [HTTP/3, HTTP/2]. It never delays a dial.
	PreferH2               bool
	frameHedges, hedgeWins atomic.Uint64
	hedgeWait, hedgeRead   atomic.Int64
	// TraceDownload enables duration and heartbeat counters for cursor downloads.
	TraceDownload bool
	timings       flowTimings

	paths    []Path
	timeout  time.Duration
	id       string
	target   string
	active   atomic.Int32
	lost     [4]atomic.Bool
	drops    [4]chan struct{}
	attempts atomic.Uint64
	retries  atomic.Uint64
	redials  atomic.Uint64
	once     atomic.Bool
	first    *firstStream
	opening  *startupPath // set before use, never shared with another client
	started  atomic.Bool

	prefixWatch atomic.Pointer[watchdog]
	prefixReady [4]atomic.Bool
}

func NewClient(paths [2]Path, timeout time.Duration) *Client {
	return newClient(paths[:], timeout)
}

// NewDualClient adds another address of the same pinned server. Each
// pair must have the same transport ordering. The active path index is
// 0 or 1 on the first address and 2 or 3 on the second.
func NewDualClient(primary, alternate [2]Path, timeout time.Duration) *Client {
	return newClient([]Path{primary[0], primary[1], alternate[0], alternate[1]}, timeout)
}

func newClient(paths []Path, timeout time.Duration) *Client {
	var token [16]byte
	rand.Read(token[:])
	c := &Client{paths: paths, timeout: timeout, id: hex.EncodeToString(token[:])}
	for i := range paths {
		c.drops[i] = make(chan struct{})
	}
	return c
}

// Opened reports successful HEADs by transport across configured addresses.
func (c *Client) Opened() [2]bool {
	return [2]bool{c.ready[0].Load() || c.ready[2].Load(), c.ready[1].Load() || c.ready[3].Load()}
}

// OpenedPaths returns historical authentication results, not a liveness check.
func (c *Client) OpenedPaths() [4]bool {
	return [4]bool{c.ready[0].Load(), c.ready[1].Load(), c.ready[2].Load(), c.ready[3].Load()}
}

// ReplayTimeouts counts incomplete frames on an unproven retry that
// exhausted the ordinary deadline without a new committed cursor.
func (c *Client) ReplayTimeouts() uint64 { return c.replayTimeouts.Load() }

// FrameTimeouts counts partial frames abandoned with a negotiated reserve.
func (c *Client) FrameTimeouts() uint64    { return c.frameTimeouts.Load() }
func (c *Client) Stalls() uint64           { return c.stalls.Load() }
func (c *Client) Active() int              { return int(c.active.Load()) }
func (c *Client) Counts() (uint64, uint64) { return c.attempts.Load(), c.retries.Load() }

// DropActive simulates permanent path loss, including outstanding requests.
func (c *Client) DropActive() {
	c.disable(c.Active())
}

// DropAddress disables both transports on the selected address in a
// dual-address fault injection test. Outstanding requests are canceled.
func (c *Client) DropAddress() {
	i := c.Active()
	c.disable(i ^ 1)
	c.disable(i)
}

func (c *Client) disable(i int) {
	if c.lost[i].CompareAndSwap(false, true) {
		close(c.drops[i])
	}
}

func (c *Client) request(parent context.Context, i int, method, key string, b []byte, fast bool) ([]byte, int, error) {
	if c.lost[i].Load() {
		return nil, 0, errors.New("path removed")
	}
	ctx, cancel := context.WithTimeout(parent, c.timeout)
	defer cancel()
	go func() {
		select {
		case <-c.drops[i]:
			cancel()
		case <-ctx.Done():
		}
	}()
	path := c.paths[i]
	req, err := http.NewRequestWithContext(ctx, method, "https://"+path.Address+"/"+c.id+key, bytes.NewReader(b))
	if err != nil {
		return nil, 0, err
	}
	if method == "HEAD" && !c.BlocksOnly {
		req.Header.Set(flowHeader, flowVersion)
	}
	if method == "HEAD" && c.target != "" {
		req.Header.Set("Exchange-Target", c.target)
	}
	req.Header.Set("Cache-Control", "no-store")
	if method == "PUT" {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	c.attempts.Add(1)
	// A slow upload can legitimately take the full deadline. Short writes
	// and reads can move sooner when a second authenticated path is ready.
	var stall *watchdog
	if fast && c.Stall > 0 && c.Stall < c.timeout && (method == "GET" || method == "POST" || method == "PUT" && len(b) < uploadFloor) {
		stall = c.watchRequest(i, true, cancel, method == "PUT" && len(b) > 0)
		defer stall.pause()
	}
	res, err := path.Transport.RoundTrip(req)
	if err != nil {
		return nil, 0, err
	}
	defer res.Body.Close()
	if res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || (res.ProtoMajor != 2 && res.ProtoMajor != 3) {
		return nil, 0, errRejected
	}
	status := res.StatusCode
	if method == "HEAD" && status == 200 {
		if c.target != "" && !exact(res.Header, "Exchange-Connected", "1") {
			return nil, status, errRejected
		}
		c.canAbort[i].Store(res.Header.Get("Exchange-Abort") == "1")
		c.negotiated[i].Store(exact(res.Header, flowHeader, flowVersion))
		supportsStart := supportsPrefix(res.Header)
		if supportsStart {
			c.rememberStart(i)
		}
		c.ready[i].Store(true)
		if c.target != "" && supportsStart {
			c.prefixReady[i].Store(true)
			if w := c.prefixWatch.Load(); w != nil {
				w.armPrefix()
			}
		}
		return nil, status, nil
	}
	if method == "GET" && status == 200 {
		var body io.Reader = res.Body
		if stall != nil {
			stall.progress()
			body = &progressReader{Reader: res.Body, timer: stall}
		}
		d, err := io.ReadAll(io.LimitReader(body, chunk+1))
		if err != nil {
			return nil, 0, err
		}
		if len(d) == 0 || len(d) > chunk || res.ContentLength != int64(len(d)) {
			return nil, 0, errors.New("bad part length")
		}
		return d, status, nil
	}
	if (status == 204 && method != "HEAD") || (method == "GET" && status == 202) {
		return nil, status, nil
	}
	return nil, status, fmt.Errorf("%w: %s status %d", errRejected, method, status)
}

func (c *Client) open(ctx context.Context, prefix []byte) error {
	type trial struct {
		i   int
		err error
	}
	done := make(chan trial, len(c.paths))
	primary, early := c.StartPath()
	early = early && len(prefix) > 0
	// A previously slow standby may be eligible for a separate TCP
	// connection. Let its paired QUIC prefix authenticate first. Configure
	// the request-local transport before any opening goroutine can use it.
	var prefixDone chan bool
	if early && primary%2 == 0 && c.PreferH2 && c.SlowDownloadKbps == 0 {
		if h, ok := c.paths[primary^1].Transport.(interface{ WaitForPrefix(<-chan bool) }); ok {
			prefixDone = make(chan bool, 1)
			h.WaitForPrefix(prefixDone)
		}
	}
	// Keep the first authenticated response available if its peer is
	// delayed or fails. Each IP gets an independent, bounded race.
	var h2 [2]chan struct{}
	if !early && c.PreferH2 && !c.BlocksOnly && c.SlowDownloadKbps == 0 {
		for i := 0; i < len(c.paths); i += 2 {
			if c.waitForH2(i) {
				h2[i/2] = make(chan struct{})
			}
		}
	}
	for i := range c.paths {
		if early && i == primary {
			continue
		}
		go func() {
			ready := h2[i/2]
			if ready != nil && i%2 == 1 {
				defer close(ready) // publish the result before releasing its peer
			}
			c.headStart(ctx, i)
			if err := ctx.Err(); err != nil {
				done <- trial{i, err}
				return
			}
			start := time.Now()
			_, _, err := c.request(ctx, i, "HEAD", "", nil, false)
			if ready != nil && i%2 == 0 && err == nil {
				// QUIC can win the first handshake even when the stream
				// connection is already warm or delivers data faster.
				wait := min(time.Since(start)*2/3, 350*time.Millisecond, c.timeout/8)
				select {
				case <-ready:
				case <-time.After(wait):
				case <-ctx.Done():
					err = ctx.Err()
				}
			}
			done <- trial{i, err}
		}()
	}
	var failures error
	if early {
		err := c.start(ctx, primary, prefix)
		if err != nil && (errors.Is(err, errRejected) || ctx.Err() != nil) {
			// Terminal failures withdraw the pending standby immediately.
			if prefixDone != nil {
				close(prefixDone)
			}
			return err
		}
		if prefixDone != nil {
			prefixDone <- err == nil
		}
		if err == nil {
			c.started.Store(true)
			return nil
		}
		c.retries.Add(1)
		go func() { _, _, err := c.request(ctx, primary, "HEAD", "", nil, false); done <- trial{primary, err} }()
	}
	for range c.paths {
		r := <-done
		if r.err == nil {
			if err := ctx.Err(); err != nil {
				return err
			}
			c.active.Store(int32(r.i))
			c.streaming.Store(!c.BlocksOnly && c.negotiated[r.i].Load())
			return nil
		}
		failures = errors.Join(failures, r.err)
	}
	return failures
}

// SamePathRetries counts attempts on the previously working transport.
// The transport decides whether a fresh socket is required.
func (c *Client) SamePathRetries() uint64 { return c.redials.Load() }

func (c *Client) do(ctx context.Context, method, key string, b []byte) ([]byte, int, error) {
	return c.doRequest(ctx, method, key, b, 0, true)
}

// Only a cumulative credit POST can be superseded. A network failure on
// such a request need not rotate the active path or disrupt the download.
func (c *Client) doWithCredit(ctx context.Context, method, key string, b []byte, credit uint64) ([]byte, int, error) {
	return c.doRequest(ctx, method, key, b, credit, true)
}

func (c *Client) doRequest(ctx context.Context, method, key string, b []byte, credit uint64, fast bool) ([]byte, int, error) {
	first := c.Active()
	var failures error
	var tried attempts
	for i := first; ; {
		d, status, err := c.request(ctx, i, method, key, b, fast && tried == 0)
		if err == nil {
			if tried != 0 {
				c.active.CompareAndSwap(int32(first), int32(i))
			}
			return d, status, nil
		}
		if ctx.Err() != nil || errors.Is(err, errRejected) {
			return nil, status, err
		}
		if credit > 0 && c.confirmed.Load() >= credit {
			return nil, 0, nil
		}
		failures = errors.Join(failures, fmt.Errorf("path %d %s %s: %w", i, method, key, err))
		next, ok := c.retry(i, &tried)
		if !ok {
			return nil, 0, failures
		}
		i = next
	}
}

func partKey(n uint64) string { return "/" + strconv.FormatUint(n, 10) }

// A transport can buffer an entire window before sending the first byte.
// A cold pool admits at most 64 KiB across sessions. A full part with a fast
// acknowledgement permits larger reads. Slow acknowledgements back off
// without forcing small interactive writes to wait for a batch.
func (c *Client) upload(ctx context.Context, ep Endpoint, abort context.CancelCauseFunc, first uint64) error {
	type feedback struct {
		next    int
		initial int
		err     error
	}
	var pending []chan feedback
	var tail []byte
	var tailErr error
	var budget *uploadBudget
	initialCharge := true
	// TLS Finished and the first request can arrive as two local writes.
	// Share one small-write allowance across the first pair after a
	// negotiated managed prefix. Never replenish it while waiting.
	const smallWrite = 1024
	var splitLeft int
	capacity := uploadFloor
	if c.History != nil {
		budget = &c.History.uploads
		capacity = uploadStart
	}
	wait := func() error {
		sample := <-pending[0]
		pending = pending[1:]
		if sample.initial == capacity || sample.next < capacity && sample.next < sample.initial {
			capacity = sample.next
		}
		return sample.err
	}
	for n := first; ; n++ {
		// A byte-limited pool can run out of credit well before the
		// eight-part replay window fills. Consume contiguous receipts
		// as soon as they are ready so a fast path can grow immediately.
		for len(pending) > 0 && (len(pending) == window || len(pending[0]) != 0) {
			if err := wait(); err != nil {
				return err
			}
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if budget != nil {
			capacity = min(capacity, readLimit(budget.part(chunk)))
		}
		b, size, err := tail, len(tail), tailErr
		tail, tailErr = nil, nil
		if size == 0 {
			b = make([]byte, capacity)
			size, err = ep.Read(b)
		}
		if err != nil && err != io.EOF {
			return err
		}
		if size == 0 && err == nil {
			return io.ErrNoProgress
		}
		if size > 0 {
			// A lone interactive write must not wait behind a bulk upload.
			// Discard already-consumed bandwidth from earlier messages.
			if budget != nil && size <= smallWrite {
				for len(pending) > 0 && len(pending[0]) != 0 {
					if e := wait(); e != nil {
						return e
					}
				}
			}
			charge := budget != nil && (size > smallWrite || len(pending) > 0)
			if n == first && c.PreferH2 && c.first != nil && size < smallWrite {
				splitLeft = smallWrite - size
			} else if n == first+1 && size <= splitLeft {
				charge = false
			}
			if charge {
				var clock flowClock
				if c.TraceDownload {
					clock.begin(&c.timings.uploadQueue)
				}
				accepted, e := budget.admit(ctx, size, initialCharge)
				initialCharge = false
				clock.finish()
				if e != nil {
					return e
				}
				if accepted < size {
					// A blocked read may return a full old buffer and
					// EOF together. Preserve the suffix, order, and EOF.
					tail, tailErr = b[accepted:size:size], err
					b, size, err = b[:accepted:accepted], accepted, nil
				}
			}
			done := make(chan feedback, 1)
			pending = append(pending, done)
			key := partKey(n)
			go func() {
				start := time.Now()
				_, _, e := c.do(ctx, "PUT", key, b[:size])
				next := c.nextPart(size, len(b), time.Since(start))
				if e != nil {
					next = uploadFloor
					if ctx.Err() != nil {
						next = len(b)
					}
					abort(e)
				}
				if charge {
					single := next
					if e == nil {
						share := budget.observe(size, start, c.timeout)
						if next == len(b) && size == len(b) && share > uploadFloor {
							// Long propagation can make even a fast link miss
							// the single-receipt growth threshold. Grow into
							// measured aggregate credit, never past it.
							next = max(next, min(readLimit(share), len(b)*uploadGrowth))
						}
					}
					budget.release(size, len(b), single)
				}
				done <- feedback{next, len(b), e}
			}()
		}
		if err == io.EOF {
			if size > 0 {
				n++
			}
			// A final read returning data and EOF can fill the window.
			// Reserve one slot for EOF and collect any ready receipts.
			for len(pending) > 0 && (len(pending) == window || len(pending[0]) != 0) {
				if e := wait(); e != nil {
					return e
				}
			}
			if cause := context.Cause(ctx); cause != nil {
				return cause
			}
			// The gateway holds EOF until it commits all earlier parts.
			// Only a standalone EOF can use the short stall deadline.
			_, _, e := c.doRequest(ctx, "PUT", partKey(n), nil, 0, len(pending) == 0)
			if e != nil {
				abort(e)
			}
			// An EOF acknowledgment cannot replace a missing data receipt.
			for len(pending) > 0 {
				if err := wait(); err != nil && e == nil {
					e = err
				}
			}
			if cause := context.Cause(ctx); cause != nil {
				return cause
			}
			return e
		}
	}
}

func (c *Client) download(parent context.Context, ep Endpoint) error {
	type result struct {
		data   []byte
		status int
		err    error
	}
	// Once the next expected block times out empty, drop speculative reads.
	// Only that block is polled while idle. The server retains the window
	// until delivery, so any cancelled response can be fetched again.
	var delivered uint64
	depth := 1
	for {
		ctx, cancel := context.WithCancel(parent)
		var queue []chan result
		for {
			for len(queue) < depth {
				ch := make(chan result, 1)
				key := partKey(delivered + uint64(len(queue)))
				queue = append(queue, ch)
				go func() {
					data, status, err := c.do(ctx, "GET", key, nil)
					ch <- result{data, status, err}
				}()
			}
			p := <-queue[0]
			queue = queue[1:]
			if p.err != nil {
				cancel()
				return p.err
			}
			if p.status == http.StatusAccepted {
				cancel()
				depth = 1
				break
			}
			err := writePart(ep, p.data)
			if err != nil || len(p.data) == 0 {
				cancel()
				return err
			}
			delivered++
			depth = 1
			if len(p.data) >= 8192 {
				depth = window
			}
		}
	}
}

// Run owns ep. Requests may complete out of order. The receiver commits a
// contiguous prefix, and the client retains at most a window per direction.
func (c *Client) Run(parent context.Context, ep Endpoint) error {
	return c.Connect(parent, ep, "", nil)
}

// Connect optionally requests a destination from a policy-aware gateway.
// The callback runs before relaying bytes, after the destination has opened.
// It receives the opening error, if any, so an adapter can reply locally.
func (c *Client) Connect(parent context.Context, ep Endpoint, target string, ready func(error) error) error {
	return c.connect(parent, ep, target, ready, nil)
}

// A local reset can leave an incomplete exchange on the gateway for its
// entire idle timeout. Send one bounded release on the authenticated path.
// Never reopen the session, hide the original error or outlive its owner.
func (c *Client) abort(parent context.Context) {
	i := c.Active()
	if parent.Err() != nil || !c.canAbort[i].Load() {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 500*time.Millisecond)
	defer cancel()
	_, _, _ = c.request(ctx, i, http.MethodPost, "/abort", nil, false)
}

func (c *Client) connect(parent context.Context, ep Endpoint, target string, ready func(error) error, prefix []byte) error {
	if !c.once.CompareAndSwap(false, true) {
		return errors.New("client already used")
	}
	ctx, cancel := context.WithCancelCause(parent)
	closeEP := sync.OnceFunc(func() { ep.Close() })
	stop := context.AfterFunc(ctx, closeEP)
	defer func() { cancel(nil); stop(); closeEP() }()
	c.target = target
	err := c.open(ctx, prefix)
	opened := err == nil
	if ready != nil {
		err = errors.Join(err, ready(err))
	}
	if err != nil {
		if opened {
			cancel(err)
			c.abort(parent)
		}
		return err
	}
	done := make(chan error, 2)
	streaming := c.Streaming()
	go func() {
		var first uint64
		if len(prefix) > 0 {
			if c.first == nil {
				if _, _, err := c.do(ctx, "PUT", "/0", prefix); err != nil {
					done <- err
					return
				}
			}
			first = 1
		}
		done <- c.upload(ctx, ep, cancel, first)
	}()
	if streaming {
		go func() { done <- c.downloadFlow(ctx, ep) }()
	} else {
		go func() { done <- c.download(ctx, ep) }()
	}
	var failure error
	for range 2 {
		if err := <-done; err != nil && failure == nil {
			cancel(err)
			failure = context.Cause(ctx)
		}
	}
	if failure != nil {
		c.abort(parent)
		return failure
	}
	_, _, err = c.do(ctx, "DELETE", "", nil)
	if err == nil && c.History != nil {
		c.rememberSuccess()
	}
	return err
}
