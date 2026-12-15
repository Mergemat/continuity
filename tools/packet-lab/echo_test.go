package main

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/Mergemat/continuity/internal/labtrace"
)

func TestTimedUDPEcho(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var traces receipts
	started := time.Now().Add(-time.Second)
	done := make(chan struct{})
	go func() { defer close(done); traces.echoUDP(echo, started) }()
	defer func() {
		echo.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("echo did not exit")
		}
	}()
	client, err := net.DialUDP("udp4", nil, echo.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	check := func(p []byte, timed bool) {
		t.Helper()
		before := time.Since(started)
		if _, err := client.Write(p); err != nil {
			t.Fatal(err)
		}
		var b [2049]byte
		n, err := client.Read(b[:])
		after := time.Since(started)
		if err != nil {
			t.Fatal(err)
		}
		reply := b[:n]
		if timed {
			r, s, ok := labtrace.Times(reply)
			if !ok || r < before || s > after || s < r {
				t.Fatal("samples outside exchange", before, r, s, after)
			}
			clear(reply[34:50])
		}
		if !bytes.Equal(p, reply) {
			t.Fatal("echo changed payload", len(p))
		}
	}
	id := labtrace.ID{1}
	p := bytes.Repeat([]byte{42}, labtrace.TimedSize)
	check(bytes.Repeat([]byte{255}, 32), false)
	check(p, false)
	labtrace.Tag(p, id, 7)
	check(p, false)
	labtrace.TagTimed(p, id, 8)
	check(p[:len(p)-1], false)
	check(p, true)
	check(p, true)
	// The last ordinary datagram ensures the preceding receipt is committed.
	check(bytes.Repeat([]byte{255}, 32), false)
	want := labtrace.Receipt{Seen: 1<<7 | 1<<8, Echoed: 1<<7 | 1<<8, Duplicates: 1 << 8}
	if got, ok := traces.lookup(id); !ok || got != want {
		t.Fatal("timed and ordinary probes diverged", got)
	}
}
