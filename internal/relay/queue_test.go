package relay

import (
	"bytes"
	"io"
	"net"
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

type prefixInput struct {
	net.Conn
	chunks [][]byte
	waits  []time.Duration
}

func (p *prefixInput) SetReadDeadline(t time.Time) error {
	var wait time.Duration
	if !t.IsZero() {
		wait = time.Until(t)
	}
	p.waits = append(p.waits, wait)
	return nil
}
func (p *prefixInput) Read(dst []byte) (int, error) {
	if len(p.chunks) == 0 {
		return 0, os.ErrDeadlineExceeded
	}
	n := copy(dst, p.chunks[0])
	p.chunks[0] = p.chunks[0][n:]
	if len(p.chunks[0]) == 0 {
		p.chunks = p.chunks[1:]
	}
	return n, nil
}

type halfClosedInput struct{ prefixInput }

func (*halfClosedInput) Read([]byte) (int, error) { return 0, io.EOF }

func TestPrefixPreservesHalfClose(t *testing.T) {
	for _, wait := range []time.Duration{2 * time.Millisecond, 40 * time.Millisecond} {
		c := new(halfClosedInput)
		data, err := readPrefix(c, wait)
		if err != nil || len(data) != 0 || len(c.waits) != 2 || c.waits[1] != 0 {
			t.Fatal("half-close must fall through to the ordinary open")
		}
	}
}

func TestClientHelloPrefix(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hello := []byte{22, 3, 1, 0, 8, 1, 0, 0, 4, 3, 3, 1, 2}
		extra := []byte("next")
		for _, tc := range []struct {
			name       string
			chunks     [][]byte
			want, tail []byte
			gather     bool
		}{
			{"split", [][]byte{hello[:7], hello[7:10], append(bytes.Clone(hello[10:]), extra...)}, hello, extra, true},
			{"partial timeout", [][]byte{hello[:7], hello[7:9]}, hello[:9], nil, true},
			{"complete", [][]byte{hello, extra}, hello, extra, false},
			{"short header", [][]byte{hello[:5], extra}, hello[:5], extra, false},
			{"ordinary", [][]byte{[]byte("GET / "), extra}, []byte("GET / "), extra, false},
			{"oversized", [][]byte{{22, 3, 1, 64, 0, 1}, extra}, []byte{22, 3, 1, 64, 0, 1}, extra, false},
		} {
			in := &prefixInput{chunks: tc.chunks}
			got, err := prefix(in)
			if err != nil || !bytes.Equal(got, tc.want) || !bytes.Equal(bytes.Join(in.chunks, nil), tc.tail) {
				t.Errorf("%s got %x, remaining %x, err %v", tc.name, got, in.chunks, err)
			}
			waits := []time.Duration{40 * time.Millisecond, 0}
			if tc.gather {
				waits = []time.Duration{40 * time.Millisecond, 3 * time.Millisecond, 0}
			}
			if !slices.Equal(in.waits, waits) {
				t.Errorf("%s deadlines %v", tc.name, in.waits)
			}
		}
	})
}
