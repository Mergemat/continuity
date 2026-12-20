package relay

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

// Opt-in, reproducible comparison on loopback with fresh certificates.
// Each mode receives the same input and the same device grant. Counters
// include TLS/QUIC and HTTP, but not IP or link-layer framing.
func TestPacketWireCost(t *testing.T) {
	if os.Getenv("CONTINUITY_WIRE_TEST") != "1" {
		t.Skip("set CONTINUITY_WIRE_TEST=1 to measure both transports")
	}
	for _, mode := range []string{"ordered", "session"} {
		t.Run(mode, func(t *testing.T) {
			l := sessionFixture(t, nil, nil)
			l.config.Session = mode == "session"
			n := l.client(t)
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			m := l.meter
			report := func(phase string, base int64) {
				t.Logf("%s %s TCP=%d UDPpackets=%d HTTP=%d bytes=%d delta=%d", mode, phase, m.tcp.Load(), m.packets.Load(), m.requests.Load(), m.bytes(), m.bytes()-base)
			}
			sessionCheck(t, n)
			time.Sleep(150 * time.Millisecond)
			report("startup", 0)
			baseline := m.bytes()
			for i := range 24 {
				if err := echoSession(ctx, n, bytes.Repeat([]byte{byte(i)}, 384), i%4 == 0); err != nil {
					t.Fatal(err)
				}
			}
			time.Sleep(250 * time.Millisecond)
			report("short", baseline)
			bulk := m.bytes()
			if err := echoSession(ctx, n, bytes.Repeat([]byte{0x83, 0xcf}, 2<<20), false); err != nil {
				t.Fatal(err)
			}
			time.Sleep(250 * time.Millisecond)
			report("bulk", bulk)
			idle := m.bytes()
			time.Sleep(10 * time.Second)
			report("idle", idle)
			if l.config.Session && (m.tcp.Load() != 1 || m.packets.Load() != 0 || m.bytes() != idle) {
				t.Fatal("idle or parallel traffic")
			}
		})
	}
}

// Observe only the total encrypted bytes sent client to gateway during
// one isolated write. Include the first OPEN separately from later data.
func TestSessionWireLengths(t *testing.T) {
	if os.Getenv("CONTINUITY_WIRE_TEST") != "1" {
		t.Skip("set CONTINUITY_WIRE_TEST=1 to sample isolated writes")
	}
	l := sessionFixture(t, nil, nil)
	n := l.client(t)
	sessionCheck(t, n)
	a, b := net.Pipe()
	defer a.Close()
	a.SetDeadline(time.Now().Add(25 * time.Second))
	go n.TCP(t.Context(), pipe{b}, testTarget)
	buf := make([]byte, 2048)
	send := func(size int) int {
		before := l.meter.up.Load()
		if _, err := a.Write(buf[:size]); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(a, buf[:size]); err != nil {
			t.Fatal(err)
		}
		return int(l.meter.up.Load() - before)
	}
	send(128)
	for _, pair := range [][2]int{{32, 64}, {100, 186}, {256, 405}, {510, 824}, {1050, 1270}, {1472, 1872}} {
		var samples [2][]int
		for range 32 {
			for i, size := range pair {
				samples[i] = append(samples[i], send(size))
			}
		}
		t.Logf("lengths %d %d %v %v", pair[0], pair[1], samples[0], samples[1])
	}
}
