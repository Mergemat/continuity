package exchange

import "time"

// A retry budget belongs to an individual request or a stream cursor.
// Prevent looping when two stale, previously verified paths both fail.
type attempts uint8

const repeated attempts = 1 << 4

func (c *Client) usable(i int) bool {
	return i < len(c.paths) && !c.lost[i].Load()
}

// A blocks-only peer cannot resume a streaming session's byte cursor.
func (c *Client) compatible(i int) bool {
	return !c.Streaming() || c.negotiated[i].Load()
}

func (c *Client) hasReserve(i int) bool {
	for j := range c.paths {
		if j != i && c.usable(j) && c.ready[j].Load() && c.compatible(j) {
			return true
		}
	}
	return false
}

// The managed packet client orders each pair [HTTP/3, HTTP/2]. Only
// remember QUIC after at least 1 KiB reached the local socket on this
// attempt. Dual addresses have a separate recovery budget.
func (c *Client) canReturnToQUIC(delivered uint64) bool {
	return delivered >= 1024 && c.PreferH2 && c.History != nil && c.HedgeFrames &&
		c.SlowDownloadKbps == 0 && c.Stall == 4*time.Second && c.Streaming() &&
		len(c.paths) == 2 && c.paths[0].Address == c.paths[1].Address &&
		c.usable(0) && c.ready[0].Load() && c.negotiated[0].Load() &&
		c.ready[1].Load() && c.negotiated[1].Load()
}

func (c *Client) retry(i int, tried *attempts) (int, bool) {
	// A stream can fail after RoundTrip returned a valid response. Switch
	// back to the ordinary transport before any same-path cursor retry.
	if c.usesOpening(i) {
		c.opening.transport.WithdrawOpening()
	}
	first := *tried == 0
	if !first && (len(c.paths) == 2 || *tried&repeated != 0) {
		return 0, false
	}
	*tried |= 1 << i
	// Follow a concurrent successful switch, then prefer a new address
	// on the same transport, the other transport there, and the other
	// transport at the original address.
	order := [4]int{c.Active(), i ^ 2, i ^ 3, i ^ 1}
	for _, j := range order {
		if *tried&(1<<j) == 0 && c.usable(j) && c.ready[j].Load() && c.compatible(j) {
			c.retries.Add(1)
			return j, true
		}
	}
	if first && c.usable(i) && c.ready[i].Load() {
		// A single available protocol can still recover a socket failure.
		*tried |= repeated
		c.redials.Add(1)
		c.retries.Add(1)
		return i, true
	}
	// The remaining handshakes may still be pending at the first failure.
	// One final attempt is allowed. Each underlying dial still requires TLS.
	if first {
		for _, j := range order {
			if j != i && c.usable(j) && (!c.ready[j].Load() || c.compatible(j)) {
				*tried |= repeated
				c.retries.Add(1)
				return j, true
			}
		}
	}
	return 0, false
}
