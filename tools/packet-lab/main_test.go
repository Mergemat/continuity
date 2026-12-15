package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestRespond(t *testing.T) {
	for _, tc := range []struct {
		name     string
		up, down uint32
		reject   bool
	}{
		{"empty", 0, 0, false}, {"both", 45678, 90123, false},
		{"oversized upload", 4<<20 + 1, 0, true}, {"oversized download", 0, 8<<20 + 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			go new(receipts).respond(server)
			client.SetDeadline(time.Now().Add(2 * time.Second))
			var header [40]byte
			copy(header[:], "0123456789abcdef0123456789abcdef")
			binary.BigEndian.PutUint32(header[32:], tc.up)
			binary.BigEndian.PutUint32(header[36:], tc.down)
			if _, err := client.Write(header[:]); err != nil {
				t.Fatal(err)
			}
			if tc.reject {
				if n, err := client.Read(header[:]); n != 0 || err != io.EOF {
					t.Fatal("expected rejection", n, err)
				}
				return
			}
			payload := bytes.Repeat([]byte{42}, int(tc.up))
			if len(payload) > 0 {
				if _, err := client.Write(payload); err != nil {
					t.Fatal(err)
				}
			}
			reply, err := io.ReadAll(io.LimitReader(client, int64(tc.down)+97))
			if err != nil || len(reply) != int(tc.down)+96 {
				t.Fatal("unexpected response", len(reply), err)
			}
			up := sha256.Sum256(payload)
			end := len(reply) - 32
			down := sha256.Sum256(reply[64:end])
			if !bytes.Equal(reply[:32], header[:32]) || !bytes.Equal(reply[32:64], up[:]) || !bytes.Equal(reply[end:], down[:]) {
				t.Fatal("wrong challenge or digest")
			}
		})
	}
}

func TestBoundedEcho(t *testing.T) {
	for _, early := range []bool{true, false} {
		client, server := net.Pipe()
		client.SetDeadline(time.Now().Add(4 * time.Second))
		done := make(chan struct{})
		go func() { defer close(done); new(receipts).respond(server) }()
		var h [40]byte
		binary.BigEndian.PutUint64(h[32:], ^uint64(0))
		if _, err := client.Write(h[:]); err != nil {
			t.Fatal(err)
		}
		var record, reply [2048]byte
		for i := range 96 {
			record[0] = byte(i)
			if early && i == 1 {
				client.Close()
				break
			}
			if _, err := client.Write(record[:]); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(client, reply[:]); err != nil || reply != record {
				t.Fatal(i, err)
			}
		}
		if !early {
			if n, err := client.Read(reply[:]); n != 0 || err != io.EOF {
				t.Fatal("missing EOF", n, err)
			}
			client.Close()
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("stuck target")
		}
	}
}
