package relay

import (
	"sync"
	"time"
)

const (
	retryLifetime = 1500 * time.Millisecond
	retrySlots    = 256
)

// One attachment owns one sequence space and one byte allowance. Allocate
// slots on first use so a short exchange need not reserve the full replay history.
type retryCache struct {
	mu               sync.Mutex
	slots            [retrySlots]*retryCacheEntry
	last             uint32
	credit           int // thirds of a byte
	started, retired bool
}

type retryCacheEntry struct {
	id   uint32
	when time.Time
	n    int
	data [maxPacket]byte
}

func (e *retryCacheEntry) erase() {
	clear(e.data[:e.n])
	e.n = 0
}

func (c *retryCache) remember(now time.Time, p []byte) uint32 {
	if len(p) < 11 || len(p) > maxPacket {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.retired {
		return 0
	}

	// Counting in thirds preserves the exact fraction for short packets.
	// Neither an idle cache nor a wrapped sequence renews the initial grant.
	const grant = 3 * (maxPacket + 5)
	if !c.started {
		c.started = true
		c.credit = grant
	}
	c.credit = min(6*grant, c.credit+len(p)+5)
	c.last++
	i := c.last % retrySlots
	e := c.slots[i]
	if e == nil {
		e = new(retryCacheEntry)
		c.slots[i] = e
	} else {
		e.erase()
	}
	e.id, e.when, e.n = c.last, now, copy(e.data[:], p)
	return c.last
}

func (c *retryCache) take(now time.Time, id uint32, dst []byte) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.slots[id%retrySlots]
	if e == nil || e.n == 0 || e.id != id {
		return 0
	}
	if now.Sub(e.when) >= retryLifetime {
		e.erase()
		return 0
	}
	cost := 3 * (e.n + 5)
	if len(dst) < e.n || cost > c.credit {
		return 0
	}
	c.credit -= cost
	n := copy(dst, e.data[:e.n])
	e.erase()
	return n
}

func (c *retryCache) prune(now time.Time) (last uint32, live bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Do not pin the high-water mark of a burst for the lifetime of
	// an idle association. Discard expired storage even when the packet
	// was already consumed. A busy ring can still reuse warm slots.
	for i, e := range c.slots {
		if e == nil {
			continue
		}
		if now.Sub(e.when) >= retryLifetime {
			e.erase()
			c.slots[i] = nil
		} else if e.n != 0 {
			live = true
		}
	}
	if !live {
		clear(c.slots[:])
	}
	return c.last, live
}

func (c *retryCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.retired = true
	for i, e := range c.slots {
		if e != nil {
			e.erase()
			c.slots[i] = nil
		}
	}
}
