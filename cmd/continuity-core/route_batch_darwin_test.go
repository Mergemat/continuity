package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mergemat/continuity/internal/labtrace"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// A longer synthetic burst puts the sender history under pressure.
// Every reply must match its original, including duplicate arrivals.
const batchSize = labtrace.TimedSize

type batchPayloads [labtrace.BatchCount][batchSize]byte
type batchReception struct {
	at            [labtrace.BatchCount]time.Time
	entered, left [labtrace.BatchCount]time.Duration
	duplicates    int
	err           error
}

func readBatch(r io.Reader, offered *batchPayloads, timed bool) *batchReception {
	var b [batchSize + 1]byte
	got := new(batchReception)
	for {
		n, err := r.Read(b[:])
		if err != nil {
			var timeout net.Error
			if !errors.As(err, &timeout) || !timeout.Timeout() {
				got.err = err
			}
			return got
		}
		at := time.Now()
		var entered, left time.Duration
		if timed {
			var ok bool
			entered, left, ok = labtrace.Times(b[:n])
			if !ok {
				got.err = errors.New("missing or invalid gateway timestamps")
				return got
			}
			// Only the echo service's two time fields may have changed.
			clear(b[34:50])
		}
		i := int(binary.BigEndian.Uint16(b[32:34]))
		if n != batchSize || i >= len(offered) || !bytes.Equal(b[:n], offered[i][:]) {
			got.err = errors.New("invalid batch echo")
			return got
		}
		if got.at[i].IsZero() {
			got.at[i], got.entered[i], got.left[i] = at, entered, left
		} else {
			got.duplicates++
		}
	}
}

func routeBatch(t *testing.T, ctx context.Context, apps *stack.Stack, rate string, timed bool) {
	t.Helper()
	var interval time.Duration
	switch rate {
	case "1":
		interval = time.Millisecond
	case "2":
		interval = 2 * time.Millisecond
	case "5":
		interval = 5 * time.Millisecond
	case "10":
		interval = 10 * time.Millisecond
	case "20":
		interval = 20 * time.Millisecond
	case "40":
		interval = 40 * time.Millisecond
	default:
		t.Fatal("batch interval must be 1, 2, 5, 10, 20 or 40 ms")
	}
	dst := tcpip.FullAddress{Addr: netip.MustParseAddr("1.1.1.1"), Port: 3478, NIC: 1}
	c, err := gonet.DialUDP(apps, nil, &dst, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var challenge [32]byte
	rand.Read(challenge[:])
	var sent [labtrace.BatchCount]time.Time
	offered := new(batchPayloads)
	for i := range offered {
		p := offered[i][:]
		rand.Read(p)
		key := labtrace.Group(challenge, i/labtrace.Count)
		if timed {
			labtrace.TagTimed(p, labtrace.ID(key[:24]), i%labtrace.Count)
		} else {
			labtrace.Tag(p, labtrace.ID(key[:24]), i%labtrace.Count)
		}
		binary.BigEndian.PutUint16(p[32:], uint16(i))
	}
	warm := challenge
	warm[0] = 255
	start := time.Now()
	c.SetDeadline(start.Add(5 * time.Second))
	if n, e := c.Write(warm[:]); e != nil || n != len(warm) {
		t.Fatal("warmup write", n, e)
	}
	var answer [64]byte
	if n, e := c.Read(answer[:]); e != nil || !bytes.Equal(answer[:n], warm[:]) {
		t.Fatal("warmup echo", n, e)
	}
	t.Logf("warmup_ms=%d", time.Since(start).Milliseconds())
	time.Sleep(550 * time.Millisecond)
	c.SetDeadline(time.Now().Add(12*time.Second + interval*labtrace.BatchCount))
	result := make(chan *batchReception, 1)
	go func() { result <- readBatch(c, offered, timed) }()
	next := time.Now()
	for i := range offered {
		time.Sleep(time.Until(next))
		sent[i] = time.Now()
		if n, e := c.Write(offered[i][:]); e != nil || n != batchSize {
			t.Fatal("batch write", i, n, e)
		}
		next = next.Add(interval)
		// Bound catch-up when the application was descheduled.
		if sent[i].Sub(next) > 2*interval {
			next = sent[i].Add(interval)
		}
	}
	elapsed := sent[len(sent)-1].Sub(sent[0])
	if err := c.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	got := <-result
	if got.err != nil {
		t.Fatal(got.err)
	}
	var received [labtrace.BatchGroups]uint64
	var delays []time.Duration
	var samples []timingSample
	for i, at := range got.at {
		if at.IsZero() {
			continue
		}
		if at.Before(sent[i]) {
			t.Fatal("reply predates request")
		}
		received[i/labtrace.Count] |= 1 << (i % labtrace.Count)
		delays = append(delays, at.Sub(sent[i]))
		if timed {
			samples = append(samples, timingSample{sent[i], at, got.entered[i], got.left[i]})
		}
	}
	slices.Sort(delays)
	within := func(deadline time.Duration) int { n, _ := slices.BinarySearch(delays, deadline+1); return n }
	pct := func(p int) int64 {
		if len(delays) == 0 {
			return -1
		}
		return delays[(len(delays)*p-1)/100].Milliseconds()
	}
	t.Logf("batch_echo=%d/%d offered_us=%d offered_mbps=%.3f median_ms=%d p95_ms=%d within500=%d within1000=%d within2000=%d duplicate_replies=%d",
		len(delays), len(offered), elapsed.Microseconds(), float64((len(sent)-1)*batchSize*8)/elapsed.Seconds()/1e6, pct(50), pct(95), within(500*time.Millisecond), within(time.Second), within(2*time.Second), got.duplicates)
	if timed && len(samples) != 0 {
		stats, err := relativeDelays(samples)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("timed_echo=%d request_extra_p50_us=%d request_extra_p95_us=%d request_extra_max_us=%d reply_extra_p50_us=%d reply_extra_p95_us=%d reply_extra_max_us=%d service_p95_us=%d service_max_us=%d",
			len(samples), stats.ForwardP50.Microseconds(), stats.ForwardP95.Microseconds(), stats.ForwardMax.Microseconds(),
			stats.ReverseP50.Microseconds(), stats.ReverseP95.Microseconds(), stats.ReverseMax.Microseconds(),
			stats.ServiceP95.Microseconds(), stats.ServiceMax.Microseconds())
	}
	var replies [labtrace.BatchGroups]labtrace.Reply
	queryReceipt(t, ctx, apps, challenge, labtrace.BatchQuery, replies[:])
	before, local, after, dups := 0, 0, 0, 0
	for i, b := range replies {
		r, e := b.Decode(labtrace.Group(challenge, i), received[i])
		if e != nil {
			t.Fatal("batch receipt", i, e)
		}
		before += bits.OnesCount64(labtrace.All &^ r.Seen)
		local += bits.OnesCount64(r.Seen &^ r.Echoed)
		after += bits.OnesCount64(r.Echoed &^ received[i])
		dups += bits.OnesCount64(r.Duplicates)
	}
	t.Logf("batch_before=%d echo_write_failed=%d batch_after=%d duplicate_requests=%d", before, local, after, dups)
	if got.duplicates != 0 || dups != 0 || len(delays) == 0 || before+local+after+len(delays) != len(sent) {
		t.Error("empty or inconsistent batch")
	}
}

func TestRouteBatchCollector(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		offered := new(batchPayloads)
		for i := range offered {
			binary.BigEndian.PutUint16(offered[i][32:], uint16(i))
		}
		r, w := net.Pipe()
		defer r.Close()
		defer w.Close()
		r.SetDeadline(time.Now().Add(time.Second))
		start := time.Now()
		go func() {
			w.Write(offered[719][:])
			time.Sleep(5 * time.Millisecond)
			w.Write(offered[0][:])
			w.Write(offered[719][:])
		}()
		got := readBatch(r, offered, false)
		if got.err != nil || got.duplicates != 1 || !got.at[719].Equal(start) || got.at[0].Sub(start) != 5*time.Millisecond {
			t.Fatal("lost timing or duplicate")
		}
		corrupt := offered[718]
		corrupt[101] ^= 2
		for _, b := range [][]byte{corrupt[:], corrupt[:10], append(offered[1][:], 0)} {
			if err := readBatch(bytes.NewReader(b), offered, false).err; err == nil || errors.Is(err, io.EOF) {
				t.Fatal("accepted invalid frame")
			}
		}
	})
}

func TestTimedCollector(t *testing.T) {
	offered := new(batchPayloads)
	id := labtrace.ID{7}
	labtrace.TagTimed(offered[0][:], id, 0)
	stamped := offered[0]
	if !labtrace.StampTimed(stamped[:], 100, 120) {
		t.Fatal("invalid test payload")
	}
	got := readBatch(bytes.NewReader(stamped[:]), offered, true)
	if !errors.Is(got.err, io.EOF) || got.at[0].IsZero() || got.entered[0] != 100 || got.left[0] != 120 {
		t.Fatal("valid timed reply was lost", got.err)
	}
	bad := stamped
	bad[50] ^= 1
	for _, b := range [][]byte{offered[0][:], stamped[:24], bad[:], append(stamped[:], 0)} {
		if err := readBatch(bytes.NewReader(b), offered, true).err; err == nil || errors.Is(err, io.EOF) {
			t.Fatal("accepted missing timestamp or payload corruption")
		}
	}
	if err := readBatch(bytes.NewReader(stamped[:]), offered, false).err; err == nil || errors.Is(err, io.EOF) {
		t.Fatal("ordinary mode ignored modified payload")
	}
}
