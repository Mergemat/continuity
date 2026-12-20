package relay

import (
	"encoding/binary"
	"io"
	"sync"
	"sync/atomic"

	"github.com/Mergemat/continuity/internal/flowwire"
)

const (
	downloadHeader = "Continuity-Download"
	// A sequence number is local to one admitted TCP download. Retransmissions
	// keep the number, but datagramLink always uses a new packet counter.
	downloadPrefix  = 8
	downloadPayload = datagramPayload - downloadPrefix
	downloadWindow  = 512
	downloadBytes   = downloadWindow * downloadPayload
)

// Both paths carry the same numbered records. Either can arrive first.
// Keep a byte limit as well as a record limit because TLS frames are larger.
type downloadReceiver struct {
	local     io.Writer
	mu        sync.Mutex
	delivered uint64
	pending   map[uint64][]byte
	buffered  int
	link      atomic.Pointer[datagramLink]
	ended     bool
	failed    error
}

func (r *downloadReceiver) accept(p []byte, packet bool) (uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failed != nil {
		return 0, r.failed
	}
	if len(p) < downloadPrefix {
		return 0, flowwire.ErrRecord
	}
	id := binary.BigEndian.Uint64(p)
	data := p[downloadPrefix:]
	if id == 0 {
		return 0, flowwire.ErrRecord
	}
	if id <= r.delivered {
		return r.delivered, nil
	}
	if r.ended || id-r.delivered > downloadWindow {
		return 0, flowwire.ErrRecord
	}
	if len(data) == 0 {
		if packet || id != r.delivered+1 || len(r.pending) != 0 {
			return 0, flowwire.ErrRecord
		}
		r.ended = true
		return r.delivered, nil
	}
	if id != r.delivered+1 {
		if r.pending == nil {
			r.pending = make(map[uint64][]byte)
		}
		if _, stored := r.pending[id]; !stored {
			if r.buffered+len(data) > downloadBytes {
				return 0, flowwire.ErrRecord
			}
			r.buffered += len(data)
			r.pending[id] = append([]byte(nil), data...)
		}
		return r.delivered, nil
	}
	for data != nil {
		n, err := r.local.Write(data)
		if err == nil && n != len(data) {
			err = io.ErrShortWrite
		}
		if err != nil {
			r.failed = err
			return 0, err
		}
		r.delivered++
		r.buffered -= len(r.pending[r.delivered])
		delete(r.pending, r.delivered)
		data = r.pending[r.delivered+1]
	}
	return r.delivered, nil
}

func (r *downloadReceiver) Write(data []byte) (int, error) {
	delivered, err := r.accept(data, false)
	if err != nil {
		return 0, err
	}
	// A late TLS record may have released an entire run of UDP packets.
	// Report that progress even if the destination is now idle.
	if delivered > binary.BigEndian.Uint64(data) {
		if link := r.link.Load(); link != nil {
			var ack [16]byte
			binary.BigEndian.PutUint64(ack[:], delivered)
			link.write(ack[:])
		}
	}
	return len(data), nil
}

func (r *downloadReceiver) CloseWrite() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.ended || r.failed != nil {
		return flowwire.ErrRecord
	}
	if c, ok := r.local.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return io.ErrClosedPipe
}

// A full-size challenge is returned on the observed UDP path. No application
// data is sent to a new address until the peer has echoed the challenge.
func (r *downloadReceiver) receive(l *datagramLink, p []byte) error {
	if len(p) == datagramPayload && binary.BigEndian.Uint64(p) == 0 {
		r.link.Store(l)
		return l.write(p[downloadPrefix : downloadPrefix+16])
	}
	if len(p) <= downloadPrefix || len(p) > datagramPayload {
		return flowwire.ErrRecord
	}
	delivered, err := r.accept(p, true)
	if err != nil {
		return err
	}
	var ack [16]byte
	binary.BigEndian.PutUint64(ack[:], delivered)
	copy(ack[8:], p[:8])
	return l.write(ack[:])
}
