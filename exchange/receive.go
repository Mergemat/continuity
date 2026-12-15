package exchange

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"time"
)

var errRotate = errors.New("renew download")

// Streaming reports the download mode negotiated during session opening.
func (c *Client) Streaming() bool {
	return c.streaming.Load()
}

// A response may outlive the ordinary request timeout. Bound the time
// without progress, pausing the network watchdog during local writes.
func (c *Client) receive(ctx context.Context, path int, ep Endpoint, updates chan<- uint64, buf []byte, fast bool) error {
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
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+p.Address+"/"+c.id+"/flow"+partKey(c.received.Load()), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Cache-Control", "no-store")
	timeout := c.timeout
	if fast && c.Stall > 0 && c.Stall < timeout && c.ready[path^1].Load() && !c.lost[path^1].Load() {
		timeout = c.Stall
	}
	timer := time.AfterFunc(timeout, func() {
		if timeout < c.timeout {
			c.stalls.Add(1)
		}
		cancel()
	})
	defer timer.Stop()
	c.attempts.Add(1)
	res, err := p.Transport.RoundTrip(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || (res.ProtoMajor != 2 && res.ProtoMajor != 3) || res.StatusCode != 200 || res.Header.Get(flowHeader) != flowVersion {
		return errRejected
	}
	if !fast {
		c.active.Store(int32(path))
	}
	body := &progressReader{res.Body, timer, timeout}
	var header [4]byte
	for {
		if _, err := io.ReadFull(body, header[:]); err != nil {
			return err
		}
		size := binary.BigEndian.Uint32(header[:])
		switch size {
		case endFrame:
			if err := ep.CloseWrite(); err != nil {
				return errors.Join(errRejected, err)
			}
			return nil
		case rotateFrame:
			return errRotate
		case 0:
			continue
		}
		if size > pageSize {
			return errRejected
		}
		if _, err := io.ReadFull(body, buf[:size]); err != nil {
			return err
		}
		timer.Stop()
		if err := writePart(ep, buf[:size]); err != nil {
			// A failed local write may have partially succeeded. Never replay it.
			return errors.Join(errRejected, err)
		}
		pos := c.received.Add(uint64(size))
		if pos/ackStep != (pos-uint64(size))/ackStep {
			select {
			case updates <- pos:
			case <-ctx.Done():
				return context.Cause(ctx)
			}
		}
		timer.Reset(timeout)
	}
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
	var firstErr error
	path := c.Active()
	for {
		before := c.received.Load()
		err := c.receive(ctx, path, ep, updates, buf, firstErr == nil)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if errors.Is(err, errRejected) {
			return err
		}
		if err == errRotate {
			path = c.Active()
			firstErr = nil
			continue
		}
		// Each newly delivered prefix establishes a new recovery point.
		if firstErr != nil && c.received.Load() == before {
			return errors.Join(firstErr, err)
		}
		c.retries.Add(1)
		firstErr = err
		path = c.retryPath(path)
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
			if _, _, err := c.do(ctx, "POST", "/flow"+partKey(pos), nil); err != nil {
				stop(err)
				return
			}
		}
	}
}
