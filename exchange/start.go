package exchange

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"time"
)

// A gateway advertises this operation on authenticated cursor opens.
// It commits upload part zero and returns the ordinary download stream.
const (
	startHeader  = "Exchange-Start"
	startVersion = "prefix-1"
	MaxPrefix    = 16 << 10
)

func IsStart(r *http.Request) bool {
	return r.Method == "POST" && r.Header.Get(startHeader) == startVersion &&
		r.Header.Get(flowHeader) == flowVersion && r.ContentLength > 0 && r.ContentLength <= MaxPrefix
}

func (c *Client) rememberStart(i int) {
	if c.History == nil {
		return
	}
	h := c.History
	h.mu.Lock()
	h.startUntil[i] = time.Now().Add(time.Minute)
	h.mu.Unlock()
}

// StartPath returns a recently confirmed path in this device's own pool.
// A hint never replaces certificate verification or gateway authorization.
func (c *Client) StartPath() (int, bool) {
	h := c.History
	if h == nil || c.BlocksOnly {
		return 0, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	for _, i := range []int{h.last, h.last ^ 1, h.last ^ 2, h.last ^ 3} {
		if c.SlowDownloadKbps == 0 && c.usable(i^1) && now.Before(h.startUntil[i^1]) && h.slower(i, now) {
			continue
		}
		if c.usable(i) && now.Before(h.startUntil[i]) && !now.Before(h.until[i]) {
			return i, true
		}
	}
	return 0, false
}

type firstStream struct {
	path     int
	response *http.Response
	cancel   context.CancelFunc
}

// Authenticate each replacement link normally. An interrupted POST may
// already have delivered its bytes. Fallback uses the same ID and part 0.
func (c *Client) start(ctx context.Context, i int, data []byte) error {
	ctx, cancel := context.WithCancel(ctx)
	defer func() {
		if c.first == nil {
			cancel()
		}
	}()
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+c.paths[i].Address+"/"+c.id, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(flowHeader, flowVersion)
	req.Header.Set(startHeader, startVersion)
	if c.target != "" {
		req.Header.Set("Exchange-Target", c.target)
	}
	go func() {
		select {
		case <-c.drops[i]:
			cancel()
		case <-ctx.Done():
		}
	}()
	timer := c.watch(i, true, cancel)
	c.attempts.Add(1)
	res, err := c.paths[i].Transport.RoundTrip(req)
	timer.pause()
	if err != nil {
		return err
	}
	if res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || (res.ProtoMajor != 2 && res.ProtoMajor != 3) ||
		res.StatusCode != 200 || res.Header.Get(startHeader) != startVersion || res.Header.Get(flowHeader) != flowVersion ||
		(c.target != "" && res.Header.Get("Exchange-Connected") != "1") {
		res.Body.Close()
		return errRejected
	}
	c.canAbort[i].Store(res.Header.Get("Exchange-Abort") == "1")
	c.first = &firstStream{i, res, cancel}
	c.ready[i].Store(true)
	c.negotiated[i].Store(true)
	c.active.Store(int32(i))
	c.streaming.Store(true)
	c.rememberStart(i)
	return nil
}

// ConnectPrefix owns ep and sends an already buffered, non-empty first
// chunk. The caller has explicitly accepted deferred connection errors.
func (c *Client) ConnectPrefix(parent context.Context, ep Endpoint, target string, prefix []byte) error {
	if len(prefix) == 0 || len(prefix) > MaxPrefix {
		ep.Close()
		return errors.New("invalid first part size")
	}
	return c.connect(parent, ep, target, nil, prefix)
}

func (c *Client) StartedWithPrefix() bool { return c.started.Load() }
