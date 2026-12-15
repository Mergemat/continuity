package main

import (
	"errors"
	"math"
	"slices"
	"testing"
	"time"
)

type timingSample struct {
	sent, received time.Time
	entered, left  time.Duration
}

type timingStats struct {
	ForwardP50, ForwardP95, ForwardMax time.Duration
	ReverseP50, ReverseP95, ReverseMax time.Duration
	ServiceP95, ServiceMax             time.Duration
}

// The clocks can have different origins. Assuming negligible drift over the
// batch, subtracting each direction's minimum cancels its constant offset.
// The result measures excess over the fastest observed trip in that direction.
// Service time uses just the gateway clock.
func relativeDelays(samples []timingSample) (timingStats, error) {
	n := len(samples)
	if n == 0 {
		return timingStats{}, errors.New("no timing samples")
	}
	origin := samples[0].sent
	for _, s := range samples {
		if s.sent.Before(origin) {
			origin = s.sent
		}
	}
	forward, reverse, service := make([]time.Duration, n), make([]time.Duration, n), make([]time.Duration, n)
	for i, s := range samples {
		if s.sent.IsZero() || s.received.IsZero() || s.received.Before(s.sent) ||
			s.entered <= 0 || s.left < s.entered {
			return timingStats{}, errors.New("invalid probe timestamps")
		}
		sent, received := s.sent.Sub(origin), s.received.Sub(origin)
		// Time.Sub saturates. Both elapsed values must be representable
		// and nonnegative so subtracting gateway durations cannot overflow.
		if sent < 0 || received < sent || received == math.MaxInt64 && !origin.Add(received).Equal(s.received) {
			return timingStats{}, errors.New("client time span overflow")
		}
		forward[i] = s.entered - sent
		reverse[i] = received - s.left
		service[i] = s.left - s.entered
	}
	for _, d := range [][]time.Duration{forward, reverse} {
		slices.Sort(d)
		base := d[0]
		if base < 0 && d[n-1] > math.MaxInt64+base {
			return timingStats{}, errors.New("relative delay overflow")
		}
		for i := range d {
			d[i] -= base
		}
	}
	slices.Sort(service)
	// Zero-based nearest ranks, ceil(p*n)-1.
	p50, p95 := (n-1)/2, n-1-n/20
	return timingStats{
		ForwardP50: forward[p50], ForwardP95: forward[p95], ForwardMax: forward[n-1],
		ReverseP50: reverse[p50], ReverseP95: reverse[p95], ReverseMax: reverse[n-1],
		ServiceP95: service[p95], ServiceMax: service[n-1],
	}, nil
}

func TestRelativeDelays(t *testing.T) {
	const ms = time.Millisecond
	for _, offset := range []time.Duration{time.Second, math.MaxInt64 - time.Second} {
		start := time.Unix(1234567890, 0)
		probe := func(at, fwd, work, rev time.Duration) timingSample {
			sent := start.Add(at)
			entered := offset + at + fwd
			return timingSample{sent, sent.Add(fwd + work + rev), entered, entered + work}
		}
		// Different probes have the fastest request and fastest reply.
		// Replies arrive out of send order, and the input is unsorted.
		in := []timingSample{
			probe(20*ms, 8*ms, ms, 70*ms),
			probe(0, 5*ms, 2*ms, 20*ms),
			probe(30*ms, 15*ms, 10*ms, 15*ms),
			probe(10*ms, 45*ms, 3*ms, 10*ms),
		}
		before := slices.Clone(in)
		got, err := relativeDelays(in)
		want := timingStats{3 * ms, 40 * ms, 40 * ms, 5 * ms, 60 * ms, 60 * ms, 10 * ms, 10 * ms}
		if err != nil || got != want || !slices.Equal(before, in) {
			t.Fatalf("offset %v got %+v, err %v, want %+v, unchanged %v", offset, got, err, want, slices.Equal(before, in))
		}
	}
}

func TestRelativeDelaysSingle(t *testing.T) {
	start := time.Unix(10, 0)
	in := []timingSample{{start, start.Add(time.Second), 1, 1}}
	if got, err := relativeDelays(in); err != nil || got != (timingStats{}) {
		t.Fatalf("single probe with zero service got %+v, err %v", got, err)
	}
}

func TestRelativeDelaysNearestRank(t *testing.T) {
	const ms = time.Millisecond
	start := time.Unix(10, 0)
	var in []timingSample
	for i := ms; i <= 20*ms; i += ms {
		in = append(in, timingSample{start, start.Add(6 * i), i, 4 * i})
	}
	got, err := relativeDelays(in)
	want := timingStats{9 * ms, 18 * ms, 19 * ms, 18 * ms, 36 * ms, 38 * ms, 57 * ms, 60 * ms}
	if err != nil || got != want {
		t.Fatalf("got %+v, err %v, want %+v", got, err, want)
	}
}

func TestRelativeDelaysInvalid(t *testing.T) {
	start := time.Unix(10, 0)
	end := start.Add(time.Second)
	for name, in := range map[string][]timingSample{
		"empty":            nil,
		"missing send":     {{time.Time{}, end, 1, 2}},
		"missing reply":    {{start, time.Time{}, 1, 2}},
		"negative RTT":     {{end, start, 1, 2}},
		"zero entry":       {{start, end, 0, 1}},
		"negative entry":   {{start, end, -1, 1}},
		"reversed service": {{start, end, 2, 1}},
		"client overflow":  {{start, end.Add(math.MaxInt64), 1, 2}},
		"offset overflow":  {{start, start, math.MaxInt64, math.MaxInt64}, {end, end, 1, 1}},
	} {
		if got, err := relativeDelays(in); err == nil || got != (timingStats{}) {
			t.Errorf("%s got %+v, err %v", name, got, err)
		}
	}
}
