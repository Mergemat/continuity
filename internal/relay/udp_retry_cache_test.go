package relay

import (
	"bytes"
	"sync"
	"testing"
	"time"
)

func TestRetryCacheTake(t *testing.T) {
	var c retryCache
	now := time.Now()
	if last, live := c.prune(now); last != 0 || live {
		t.Fatal("nonempty initial cache")
	}
	if c.remember(now, make([]byte, 10)) != 0 || c.remember(now, make([]byte, maxPacket+1)) != 0 {
		t.Fatal("invalid packet consumed a sequence number")
	}
	p := append(udpHeader(nil, testTarget), 42)
	want := bytes.Clone(p)
	id := c.remember(now, p)
	clear(p)
	var dst [maxPacket]byte
	if id != 1 || c.take(now, id+retrySlots, dst[:]) != 0 || c.take(now, id, dst[:len(p)-1]) != 0 || dst != [maxPacket]byte{} {
		t.Fatal("accepted unknown ID or short buffer")
	}

	start := make(chan struct{})
	results := make(chan int, 32)
	var wg sync.WaitGroup
	for range cap(results) {
		wg.Go(func() {
			<-start
			var buf [maxPacket]byte
			n := c.take(now, id, buf[:])
			if n != 0 && !bytes.Equal(buf[:n], want) {
				t.Error("changed cached packet")
			}
			results <- n
		})
	}
	close(start)
	wg.Wait()
	close(results)
	total := 0
	for n := range results {
		total += n
	}
	if total != len(want) || c.slots[id].data != [maxPacket]byte{} {
		t.Fatal("packet not taken and scrubbed exactly once")
	}
	if last, live := c.prune(now); last != id || live {
		t.Fatal("consumed packet still live")
	}
}

func TestRetryCacheLifetime(t *testing.T) {
	var c retryCache
	now := time.Now()
	p := bytes.Repeat([]byte{42}, maxPacket)
	a, b, d := c.remember(now, p), c.remember(now, p), c.remember(now, p)
	fresh := c.remember(now.Add(time.Millisecond), p)
	expiry := now.Add(1500 * time.Millisecond)
	stale, latest := c.slots[d], c.slots[fresh]
	var dst [maxPacket]byte
	if c.take(expiry.Add(-time.Nanosecond), a, dst[:]) != len(p) || !bytes.Equal(dst[:], p) {
		t.Fatal("early expiry")
	}
	if c.take(expiry, b, dst[:]) != 0 || c.slots[b].data != [maxPacket]byte{} {
		t.Fatal("take retained expired bytes")
	}
	if last, live := c.prune(expiry); last != fresh || !live || c.slots[d] != nil || stale.data != [maxPacket]byte{} || c.slots[fresh] != latest {
		t.Fatal("prune failed to separate stale and fresh packets")
	}
	if last, live := c.prune(expiry.Add(time.Millisecond)); last != fresh || live || c.slots[fresh] != nil || latest.data != [maxPacket]byte{} {
		t.Fatal("prune retained expired bytes")
	}
}

func TestRetryCacheEvictionAndRetirement(t *testing.T) {
	var c retryCache
	now := time.Now()
	p := bytes.Repeat([]byte{73}, maxPacket)
	for id := uint32(1); id <= retrySlots; id++ {
		if c.remember(now, p) != id {
			t.Fatal("nonconsecutive sequence")
		}
	}
	c.remember(now, p[:11])
	var dst [maxPacket]byte
	if c.take(now, 1, dst[:]) != 0 || c.take(now, 2, dst[:]) != len(p) {
		t.Fatal("wrong eviction boundary")
	}
	if !bytes.Equal(c.slots[1].data[11:], make([]byte, maxPacket-11)) || c.take(now, retrySlots+1, dst[:]) != 11 {
		t.Fatal("slot reuse retained old bytes or lost the replacement")
	}
	slots := c.slots
	c.clear()
	c.clear()
	for _, e := range slots {
		if e.data != [maxPacket]byte{} {
			t.Fatal("clear left packet bytes in a released slot")
		}
	}
	if c.remember(now, p) != 0 || c.take(now, 3, dst[:]) != 0 {
		t.Fatal("retired cache revived")
	}
	if last, live := c.prune(now); live || last != retrySlots+1 {
		t.Fatal("retirement changed sequence or retained packets")
	}
}

func TestRetryCacheBudgetAndWrap(t *testing.T) {
	var c retryCache
	c.last = ^uint32(0) - 2
	now := time.Now()
	var p, dst [maxPacket]byte
	a := c.remember(now, p[:])
	b := c.remember(now, p[:])
	if a != ^uint32(0)-1 || b != ^uint32(0) || c.take(now, a, dst[:]) != maxPacket || c.take(now, b, dst[:]) != 0 {
		t.Fatal("initial allowance exceeded or missing")
	}
	// Three full originals plus the initial allowance fund exactly two repeats.
	if c.remember(now, p[:]) != 0 || c.take(now, 0, dst[:]) != maxPacket || c.take(now, b, dst[:]) != 0 {
		t.Fatal("wrap changed the allowance or lost ID zero")
	}
	if last, live := c.prune(now); last != 0 || !live {
		t.Fatal("incorrect sequence after wrap")
	}

	// After expiry there is no new grant. 11+22 packet bytes would fund
	// one repeat without the headers, but 16+27 wire bytes fall short of 48.
	now = now.Add(retryLifetime)
	c.prune(now)
	small := c.remember(now, p[:11])
	c.remember(now, p[:22])
	if c.take(now, small, dst[:]) != 0 {
		t.Fatal("repeat did not pay for its header")
	}
	c.remember(now, p[:11])
	if c.take(now, small, dst[:]) != 11 {
		t.Fatal("failed request consumed credit or retired the packet")
	}
}

func TestRetryCacheCreditCap(t *testing.T) {
	var c retryCache
	now := time.Now()
	var p, dst [maxPacket]byte
	for range retrySlots {
		c.remember(now, p[:])
	}
	for id := uint32(1); id <= 6; id++ {
		if c.take(now, id, dst[:]) != maxPacket {
			t.Fatal("credit cap too low")
		}
	}
	if c.take(now, 7, dst[:]) != 0 {
		t.Fatal("credit cap exceeded")
	}
	if n := testing.AllocsPerRun(100, func() {
		id := c.remember(now, p[:])
		c.take(now, id, dst[:])
	}); n != 0 {
		t.Fatal("allocations per warm send", n)
	}
}

func TestRetryCacheReleasesIdleBurst(t *testing.T) {
	var c retryCache
	now := time.Now()
	var p, dst [maxPacket]byte
	for i := range p {
		p[i] = byte(i + 1)
	}
	for range retrySlots {
		c.remember(now, p[:])
	}
	refs := c.slots
	if c.take(now, 1, dst[:]) != maxPacket {
		t.Fatal("missing first repeat")
	}
	next := now.Add(time.Second)
	id := c.remember(next, p[:11])
	if id != retrySlots+1 {
		t.Fatal("sequence after burst")
	}
	if _, ok := c.prune(now.Add(retryLifetime)); !ok {
		t.Fatal("lost fresh slot")
	}
	for i, e := range refs {
		if i == 1 {
			continue
		}
		if c.slots[i] != nil || e.data != [maxPacket]byte{} {
			t.Fatal("retained expired slot", i)
		}
	}
	if c.take(next.Add(time.Second), id, dst[:]) != 11 {
		t.Fatal("lost fresh payload")
	}
	if _, live := c.prune(next.Add(time.Second)); live || c.slots != [retrySlots]*retryCacheEntry{} {
		t.Fatal("idle ring still holds entries")
	}
	if c.remember(next.Add(time.Second), p[:]) != id+1 {
		t.Fatal("idle reset the sequence")
	}
}
