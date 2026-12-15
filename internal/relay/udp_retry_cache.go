package relay

import (
	"sync"
	"time"
)

const (
	retryLifetime = 1500 * time.Millisecond
	retrySlots    = 1024
	retryPageSize = 16 << 10
	retryPages    = (1 << 20) / retryPageSize
)

// One attachment owns one sequence space and one byte allowance. Allocate
// slots on first use so a short exchange need not reserve the full replay history.
type retryCache struct {
	mu    sync.Mutex
	slots [retrySlots]*retryCacheEntry
	pages [retryPages]*[retryPageSize]byte
	// Reserve scrubbed pages for reuse until the association goes idle.
	// These come out of the same 1 MiB allowance, and never cross peers.
	spare            [16]*[retryPageSize]byte
	spareCount       int
	page             uint64
	used             int
	last             uint32
	credit           int // thirds of a byte
	started, retired bool
}

// Sequence and byte history are bounded independently. A page is reused
// only after a full revolution. Its absolute number keeps a stale slot
// from returning or erasing bytes now owned by a different sequence.
type retryCacheEntry struct {
	when   time.Time
	page   uint64
	id     uint32
	off, n uint16
}

// All slot and page operations run with c.mu held.
func (c *retryCache) payload(e *retryCacheEntry) []byte {
	if e == nil || e.n == 0 || c.page-e.page >= retryPages {
		return nil
	}
	return c.pages[e.page%retryPages][e.off : e.off+e.n]
}

func (c *retryCache) erase(e *retryCacheEntry) {
	clear(c.payload(e))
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
		c.erase(e)
	}
	if c.used+len(p) > retryPageSize {
		c.page++
		c.used = 0
	}
	pi := c.page % retryPages
	b := c.pages[pi]
	if b == nil {
		if c.spareCount > 0 {
			c.spareCount--
			b = c.spare[c.spareCount]
			c.spare[c.spareCount] = nil
		} else {
			b = new([retryPageSize]byte)
		}
		c.pages[pi] = b
	} else if c.used == 0 {
		clear(b[:])
	}
	*e = retryCacheEntry{when: now, page: c.page, id: c.last, off: uint16(c.used), n: uint16(len(p))}
	c.used += copy(b[c.used:], p)
	return c.last
}

func (c *retryCache) take(now time.Time, id uint32, dst []byte) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.slots[id%retrySlots]
	data := c.payload(e)
	if data == nil || e.id != id {
		return 0
	}
	if now.Sub(e.when) >= retryLifetime {
		c.erase(e)
		return 0
	}
	cost := 3 * (len(data) + 5)
	if len(dst) < len(data) || cost > c.credit {
		return 0
	}
	c.credit -= cost
	n := copy(dst, data)
	c.erase(e)
	return n
}

func (c *retryCache) prune(now time.Time) (last uint32, live bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Release the entire burst once idle. While busy, recycle a bounded
	// number of empty pages locally between prune calls.
	var pinned [retryPages]bool
	for i := range c.slots {
		e := c.slots[i]
		if e == nil {
			continue
		}
		if now.Sub(e.when) >= retryLifetime {
			c.erase(e)
			c.slots[i] = nil
		} else if c.page-e.page >= retryPages {
			// Storage has been reassigned. Reuse the metadata on the next turn.
			e.n = 0
		} else if e.n != 0 {
			pinned[e.page%retryPages] = true
			live = true
		}
	}
	for i, keep := range pinned {
		if b := c.pages[i]; !keep && b != nil {
			if live && c.spareCount < len(c.spare) {
				clear(b[:])
				c.spare[c.spareCount] = b
				c.spareCount++
			}
			c.pages[i] = nil
		}
	}
	if !live {
		clear(c.slots[:])
		clear(c.spare[:])
		c.spareCount = 0
		c.used = 0
	}
	return c.last, live
}

func (c *retryCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.retired = true
	clear(c.spare[:])
	c.spareCount = 0
	for i, b := range c.pages {
		if b != nil {
			clear(b[:])
			c.pages[i] = nil
		}
	}
	clear(c.slots[:])
}
