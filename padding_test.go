package continuity

import (
	"bytes"
	"io"
	"testing"
)

func TestPaddingLengths(t *testing.T) {
	for _, size := range []int{12, 13, 32, 126, 127, 128, 129, 255, 256, blockSize + 12} {
		b := bytes.Repeat([]byte{42}, size)
		for range 10 {
			msg := padMessage(b)
			low := (size/128 + 1) * 128
			if len(msg) < low || len(msg) >= low+128 || !bytes.Equal(msg[:size], b) {
				t.Fatalf("invalid padding for %d bytes", size)
			}
			r := bytes.NewReader(append(msg[size:], 42))
			if err := readPadding(r, size); err != nil || r.Len() != 1 {
				t.Fatalf("padding consumed wrong length: %v", err)
			}
			if err := readPadding(bytes.NewReader(msg[size:len(msg)-1]), size); err == nil {
				t.Fatal("accepted truncated suffix")
			}
		}
	}
	for _, bad := range [][]byte{{128}, {0, 1}} {
		if readPadding(bytes.NewReader(bad), 126) == nil {
			t.Fatal("accepted malformed suffix")
		}
	}
}

func TestPaddingMismatch(t *testing.T) {
	a, b := links(t)
	a.Padding = true
	left, right, done := bridgePair(t, a, b)
	left.Write([]byte("private"))
	for range 2 {
		if <-done == nil {
			t.Fatal("mismatched padding accepted")
		}
	}
	if data, _ := io.ReadAll(right); len(data) != 0 {
		t.Fatal("data delivered before proof")
	}
}
