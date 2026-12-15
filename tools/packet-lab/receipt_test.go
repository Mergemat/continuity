package main

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"continuity.local/continuity/internal/labtrace"
)

func TestReceipt(t *testing.T) {
	var traces receipts
	id := labtrace.ID{3, 1}
	var p [32]byte
	for _, n := range []int{0, 1, 1, 44} {
		labtrace.Tag(p[:], id, n)
		traces.record(p[:], n != 0)
	}
	labtrace.Tag(p[:], labtrace.ID{4}, 5)
	traces.record(p[:], true)
	labtrace.Tag(p[:], id, 45)
	traces.record(p[:], true)
	p[0], p[1] = 4, 0
	traces.record(p[:], true)
	traces.record(p[:31], true)
	var header [40]byte
	copy(header[:], id[:])
	header[31] = 41
	binary.BigEndian.PutUint64(header[32:], labtrace.Query)
	conn, server := net.Pipe()
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	go traces.respond(server)
	if _, err := conn.Write(header[:]); err != nil {
		t.Fatal(err)
	}
	var b labtrace.Reply
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(p[:]); n != 0 || err != io.EOF {
		t.Fatal("trailing reply", n, err)
	}
	ch := [32]byte(header[:32])
	r, err := b.Decode(ch, 2)
	if err != nil || r.Seen != 3|(1<<44) || r.Echoed != 2|(1<<44) || r.Duplicates != 2 {
		t.Fatal("bad receipt", r, err)
	}
	if _, err := b.Decode(ch, 1); err == nil {
		t.Fatal("accepted missing echo")
	}
	for _, i := range []int{31, 32, 40, 48} {
		bad := b
		bad[i] ^= 128
		if _, err := bad.Decode(ch, 0); err == nil {
			t.Fatal("accepted invalid receipt", i)
		}
	}
}

func TestReceiptCapacity(t *testing.T) {
	var s receipts
	var p [32]byte
	for i := range 65 {
		labtrace.Tag(p[:], labtrace.ID{byte(i)}, 0)
		s.record(p[:], true)
	}
	if _, ok := s.lookup(labtrace.ID{64}); ok {
		t.Fatal("over capacity")
	}
	labtrace.Tag(p[:], labtrace.ID{1}, 2)
	s.record(p[:], true)
	if r, ok := s.lookup(labtrace.ID{1}); !ok || r.Seen != 5 {
		t.Fatal("lost existing run", r)
	}
}
