package relay

import (
	"bytes"
	"io"
	"testing"

	"github.com/Mergemat/continuity/internal/flowwire"
)

type readCounter struct {
	bytes.Reader
	reads int
}

func (c *readCounter) Read(p []byte) (int, error) {
	c.reads++
	return c.Reader.Read(p)
}

func BenchmarkReceiveFlow(b *testing.B) {
	for _, tc := range []struct {
		name        string
		size, count int
		udp         bool
	}{
		{"short", 768, 1, false},
		{"packets", 1200, 128, true},
		{"bulk", flowwire.MaxPayload, 64, false},
		{"mixed", 12000, 64, false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			record, err := flowwire.Seal(make([]byte, flowwire.MaxWire), tc.size, tc.size+flowwire.Header)
			if err != nil {
				b.Fatal(err)
			}
			payload := bytes.Repeat(record, tc.count)
			r := new(readCounter)
			b.ReportAllocs()
			b.SetBytes(int64(tc.size * tc.count))
			for b.Loop() {
				r.Reset(payload)
				if err := receiveFlow(r, io.Discard, tc.udp, true); err != io.EOF {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(r.reads)/float64(b.N), "reads/op")
		})
	}
}

// Unlike a bytes.Reader, a streaming body has a producer that must
// synchronize with reads. Deliver one large record per producer write.
func BenchmarkReceivePipe(b *testing.B) {
	record, err := flowwire.Seal(make([]byte, flowwire.MaxWire), flowwire.MaxPayload, flowwire.MaxWire)
	if err != nil {
		b.Fatal(err)
	}
	const count = 64
	b.SetBytes(count * flowwire.MaxPayload)
	for b.Loop() {
		r, w := io.Pipe()
		go func() {
			defer w.Close()
			for range count {
				if _, err := w.Write(record); err != nil {
					return
				}
			}
		}()
		err := receiveFlow(r, io.Discard, false, true)
		r.Close()
		if err != io.EOF {
			b.Fatal(err)
		}
	}
}
