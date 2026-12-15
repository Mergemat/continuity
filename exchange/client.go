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
// Both transports should reach the same Session.
type Path struct {
	Address   string
	Transport http.RoundTripper
}

type Client struct {
	// BlocksOnly selects the original v2 download mode for comparisons.
	BlocksOnly bool
	negotiated [2]atomic.Bool
	streaming  atomic.Bool
	received   atomic.Uint64
	// Stall is an optional first-attempt progress timeout. Set it before
	// Connect. It only applies when the alternate has already authenticated.
	Stall    time.Duration
	ready    [2]atomic.Bool
	stalls   atomic.Uint64
	paths    [2]Path
	timeout  time.Duration
	id       string
	target   string
	active   atomic.Int32
	lost     [2]atomic.Bool
	drops    [2]chan struct{}
	attempts atomic.Uint64
	retries  atomic.Uint64
	redials  atomic.Uint64
	once     atomic.Bool
}

func NewClient(paths [2]Path, timeout time.Duration) *Client {
	var token [16]byte
	rand.Read(token[:])
	return &Client{paths: paths, timeout: timeout, id: hex.EncodeToString(token[:]), drops: [2]chan struct{}{make(chan struct{}), make(chan struct{})}}
}

// Opened returns which path handshakes completed successfully. It does
// not guarantee that a previously working transport is still reachable.
func (c *Client) Opened() [2]bool { return [2]bool{c.ready[0].Load(), c.ready[1].Load()} }

func (c *Client) Stalls() uint64           { return c.stalls.Load() }
func (c *Client) Active() int              { return int(c.active.Load()) }
func (c *Client) Counts() (uint64, uint64) { return c.attempts.Load(), c.retries.Load() }

// DropActive simulates permanent path loss, including outstanding requests.
func (c *Client) DropActive() {
	i := c.Active()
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
	var stall *time.Timer
	if fast && c.Stall > 0 && c.Stall < c.timeout && c.ready[i^1].Load() && !c.lost[i^1].Load() && (method == "GET" || method == "POST" || method == "PUT" && len(b) <= 8192) {
		stall = time.AfterFunc(c.Stall, func() { c.stalls.Add(1); cancel() })
		defer stall.Stop()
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
		if c.target != "" && res.Header.Get("Exchange-Connected") != "1" {
			return nil, status, errRejected
		}
		c.negotiated[i].Store(res.Header.Get(flowHeader) == flowVersion)
		c.ready[i].Store(true)
		return nil, status, nil
	}
	if method == "GET" && status == 200 {
		var body io.Reader = res.Body
		if stall != nil {
			stall.Reset(c.Stall)
			body = &progressReader{res.Body, stall, c.Stall}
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

type progressReader struct {
	io.Reader
	timer    *time.Timer
	duration time.Duration
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.Reader.Read(b)
	if n > 0 {
		p.timer.Reset(p.duration)
	}
	return n, err
}

func (c *Client) open(ctx context.Context) error {
	type trial struct {
		i   int
		err error
	}
	done := make(chan trial, 2)
	for i := range c.paths {
		go func() { _, _, err := c.request(ctx, i, "HEAD", "", nil, false); done <- trial{i, err} }()
	}
	var failures error
	for range c.paths {
		r := <-done
		if r.err == nil {
			c.active.Store(int32(r.i))
			c.streaming.Store(!c.BlocksOnly && c.negotiated[r.i].Load())
			return nil
		}
		failures = errors.Join(failures, r.err)
	}
	return failures
}

// A socket failure need not mean the protocol has failed. When the
// alternate never authenticated, give the working transport a chance to
// reconnect. An explicitly disabled path must never be reused.
func (c *Client) retryPath(i int) int {
	if !c.lost[i].Load() && c.ready[i].Load() && (!c.ready[i^1].Load() || c.lost[i^1].Load()) {
		c.redials.Add(1)
		return i
	}
	return i ^ 1
}

// SamePathRetries counts attempts on the previously working transport.
// The transport decides whether a fresh socket is required.
func (c *Client) SamePathRetries() uint64 { return c.redials.Load() }

func (c *Client) do(ctx context.Context, method, key string, b []byte) ([]byte, int, error) {
	first := c.Active()
	var failures error
	for attempt := range 2 {
		i := first
		if attempt == 1 {
			i = c.retryPath(first)
		}
		d, status, err := c.request(ctx, i, method, key, b, attempt == 0)
		if err == nil {
			if attempt == 1 {
				c.active.CompareAndSwap(int32(first), int32(i))
			}
			return d, status, nil
		}
		if ctx.Err() != nil || errors.Is(err, errRejected) {
			return nil, status, err
		}
		failures = errors.Join(failures, fmt.Errorf("path %d %s %s: %w", i, method, key, err))
		if attempt == 0 {
			c.retries.Add(1)
		}
	}
	return nil, 0, failures
}

func partKey(n uint64) string { return "/" + strconv.FormatUint(n, 10) }

// Start with at most 256 KiB in flight. A full part with a fast
// acknowledgement permits larger reads. Slow acknowledgements back off
// without forcing small interactive writes to wait for a batch.
func (c *Client) upload(ctx context.Context, ep Endpoint, abort context.CancelCauseFunc) error {
	type feedback struct {
		elapsed time.Duration
		size    int
		err     error
	}
	var pending []chan feedback
	capacity := 32 << 10
	wait := func() error {
		sample := <-pending[0]
		pending = pending[1:]
		if sample.elapsed > 2*time.Second {
			capacity = max(16<<10, capacity/2)
		} else if sample.size == capacity && sample.elapsed < 500*time.Millisecond {
			capacity = min(chunk, capacity*2)
		}
		return sample.err
	}
	for n := uint64(0); ; n++ {
		if len(pending) == window {
			if err := wait(); err != nil {
				return err
			}
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		b := make([]byte, capacity)
		size, err := ep.Read(b)
		if err != nil && err != io.EOF {
			return err
		}
		if size == 0 && err == nil {
			return io.ErrNoProgress
		}
		if size > 0 {
			done := make(chan feedback, 1)
			pending = append(pending, done)
			key := partKey(n)
			go func() {
				start := time.Now()
				_, _, e := c.do(ctx, "PUT", key, b[:size])
				if e != nil {
					abort(e)
				}
				done <- feedback{time.Since(start), size, e}
			}()
		}
		if err == io.EOF {
			for len(pending) > 0 {
				if e := wait(); e != nil {
					return e
				}
			}
			if size > 0 {
				n++
			}
			_, _, e := c.do(ctx, "PUT", partKey(n), nil)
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
	if !c.once.CompareAndSwap(false, true) {
		return errors.New("client already used")
	}
	ctx, cancel := context.WithCancelCause(parent)
	closeEP := sync.OnceFunc(func() { ep.Close() })
	stop := context.AfterFunc(ctx, closeEP)
	defer func() { cancel(nil); stop(); closeEP() }()
	c.target = target
	err := c.open(ctx)
	if ready != nil {
		err = errors.Join(err, ready(err))
	}
	if err != nil {
		return err
	}
	done := make(chan error, 2)
	streaming := c.Streaming()
	go func() { done <- c.upload(ctx, ep, cancel) }()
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
		return failure
	}
	_, _, err = c.do(ctx, "DELETE", "", nil)
	return err
}
