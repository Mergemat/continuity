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
			go respond(server)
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
