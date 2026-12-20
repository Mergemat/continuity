package flowwire

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"testing"
)

func TestOpen(t *testing.T) {
	for _, target := range []string{"1.1.1.1:443", "[2606:4700:4700::1111]:65535"} {
		dst := netip.MustParseAddrPort(target)
		for _, packet := range []bool{false, true} {
			b, err := Open(dst, packet)
			if err != nil {
				t.Fatal(err)
			}
			d, u, err := Destination(b[:])
			if d != dst || u != packet || err != nil {
				t.Fatal(d, u, err)
			}
		}
	}
	b, _ := Open(netip.MustParseAddrPort("1.1.1.1:443"), false)
	for _, i := range []int{0, 1, 2, 8, 19} {
		bad := b
		if i == 2 {
			bad[2], bad[3] = 0, 0
		} else {
			bad[i] = 255
		}
		if _, _, err := Destination(bad[:]); err == nil {
			t.Fatalf("allowed invalid byte at %d", i)
		}
	}
	if _, err := Open(netip.MustParseAddrPort("[::ffff:1.1.1.1]:443"), true); err == nil {
		t.Fatal("mapped address")
	}
}

func TestRecordBoundary(t *testing.T) {
	b := bytes.Repeat([]byte{42}, MaxWire)
	wire, err := Seal(b, 20, 128)
	if err != nil || !bytes.Equal(wire[24:], make([]byte, 104)) {
		t.Fatal("uncleared padding", err)
	}
	for i := 1; i < len(wire); i++ {
		if _, err := Read(bytes.NewReader(wire[:i]), make([]byte, 128), 20); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("truncated at %d: %v", i, err)
		}
	}
	if _, err := Decode(wire, 19); err == nil {
		t.Fatal("oversize")
	}
	if _, err := Decode(append(wire, 1), 20); err == nil {
		t.Fatal("trailing data")
	}
	r := bytes.NewReader(bytes.Repeat(wire, 2))
	for range 2 {
		data, err := Read(r, make([]byte, 128), 20)
		if err != nil || !bytes.Equal(data, wire[4:24]) {
			t.Fatal(data, err)
		}
	}
	if _, err := Read(r, make([]byte, 128), 20); err != io.EOF {
		t.Fatal(err)
	}
}

func TestResponseFIN(t *testing.T) {
	var b bytes.Buffer
	if err := WriteFIN(&b); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= Header; i++ {
		_, err := Read(bytes.NewReader(b.Bytes()[:i]), make([]byte, Header), MaxPayload)
		if (i == Header) != (err == ErrFIN) {
			t.Fatalf("FIN prefix %d, err %v", i, err)
		}
	}
}
