package flowwire

import (
	"bytes"
	"io"
	"slices"
	"testing"
	"testing/iotest"
)

type packetSink [][]byte

func (p *packetSink) Write(b []byte) (int, error) {
	*p = append(*p, bytes.Clone(b))
	return len(b), nil
}

func TestCopyStream(t *testing.T) {
	for _, tc := range []struct {
		name    string
		limit   int
		lengths []int
	}{
		{"udp", MaxPacket, []int{1, 1200, 1200, 1200, MaxPacket, 512, 4}},
		{"tcp", MaxPayload, []int{4091, 4500, 3, MaxPayload, MaxPayload, 2, 8000}},
	} {
		var wire []byte
		var want packetSink
		for i, n := range tc.lengths {
			b := bytes.Repeat([]byte{byte(i + 1)}, MaxWire)
			total := min(MaxWire, n+Header+17)
			if i == 0 {
				total = n + Header
			}
			record, err := Seal(b, n, total)
			if err != nil {
				t.Fatal(err)
			}
			wire = append(wire, record...)
			want = append(want, bytes.Clone(record[Header:Header+n]))
		}
		for _, wrap := range []struct {
			name string
			fn   func(io.Reader) io.Reader
		}{
			{"whole", func(r io.Reader) io.Reader { return r }},
			{"byte", iotest.OneByteReader},
			{"partial", iotest.HalfReader},
			{"eof", iotest.DataErrReader},
		} {
			t.Run(tc.name+"/"+wrap.name, func(t *testing.T) {
				var got packetSink
				if err := Copy(&got, wrap.fn(bytes.NewReader(wire)), tc.limit); err != nil {
					t.Fatal(err)
				}
				if !slices.EqualFunc(want, got, bytes.Equal) {
					t.Fatal("record payload or boundaries changed")
				}
			})
		}
	}
}

func TestCopyTermination(t *testing.T) {
	fin := []byte{0, 4, 0, 0}
	data := []byte{0, 5, 0, 1, 42}
	for _, test := range []struct {
		name string
		tail []byte
		want error
	}{
		{"end", nil, nil},
		{"fin", fin, ErrFIN},
		{"extra", append(bytes.Clone(fin), 1), ErrRecord},
		{"header", data[:3], io.ErrUnexpectedEOF},
		{"payload", data[:4], io.ErrUnexpectedEOF},
		{"oversized", []byte{255, 255, 0, 1}, ErrRecord},
		{"empty", []byte{0, 5, 0, 0, 0}, ErrRecord},
		{"limit", []byte{0, 6, 0, 2, 0, 0}, ErrRecord},
	} {
		t.Run(test.name, func(t *testing.T) {
			src := iotest.DataErrReader(bytes.NewReader(append(bytes.Clone(data), test.tail...)))
			var out bytes.Buffer
			if err := Copy(&out, src, 1); err != test.want || out.String() != "*" {
				t.Fatalf("error %v, bytes %v", err, out.Bytes())
			}
		})
	}
}

type failedWrite struct{ err error }

func (w failedWrite) Write([]byte) (int, error) { return 0, w.err }

func TestCopyFailure(t *testing.T) {
	data := []byte{0, 5, 0, 1, 42}
	for _, err := range []error{nil, io.ErrClosedPipe, io.EOF} {
		want := err
		if want == nil {
			want = io.ErrShortWrite
		}
		if got := Copy(failedWrite{err}, bytes.NewReader(data), 1); got != want {
			t.Fatalf("got %v want %v", got, want)
		}
	}
	if err := Copy(io.Discard, iotest.ErrReader(io.ErrClosedPipe), 1); err != io.ErrClosedPipe {
		t.Fatal(err)
	}
}
