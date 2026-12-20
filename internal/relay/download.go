package relay

import (
	"encoding/binary"
	"io"
	"sync"

	"github.com/Mergemat/continuity/internal/flowwire"
)

const (
	// A sequence number is local to one admitted TCP download. Retransmissions
	// keep the number, but datagramLink always uses a new packet counter.
	ackSize         = 24
	downloadPrefix  = 8
	downloadPayload = datagramPayload - streamPrefix - downloadPrefix - 2
	downloadWindow  = 512
	expandedWindow  = 2048
	historyWindow   = 2 * expandedWindow
	wideTransfers   = 4
)

// Both paths carry the same numbered records. Either can arrive first.
// Keep a byte limit as well as a record limit because TLS frames are larger.
type downloadReceiver struct {
	expanded    bool
	deepHistory bool
	local       io.Writer
	mu          sync.Mutex
	delivered   uint64
	pending     map[uint64][]byte
	buffered    int
	batch       []byte
	pipe        *downloadPipe
	ended       bool
	failed      error
	// Only the UDP reader updates receipt history.
	highest, history uint64
	ack              [ackSize]byte
	unreported       int
	parity           *parityWindow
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
	limit := downloadWindow
	if r.expanded {
		limit = expandedWindow
		if r.deepHistory {
			limit = historyWindow
		}
	}
	if r.ended || id-r.delivered > uint64(limit) {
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
			if r.buffered+len(data) > limit*downloadPayload {
				return 0, flowwire.ErrRecord
			}
			r.buffered += len(data)
			r.pending[id] = append([]byte(nil), data...)
		}
		return r.delivered, nil
	}
	for data != nil {
		// Coalesce only bytes already available. Releasing a large gap
		// should not require one local socket write per recovered record.
		last := r.delivered + 1
		if len(r.pending[last+1]) > 0 {
			if r.batch == nil {
				r.batch = make([]byte, 0, flowwire.MaxPayload)
			}
			r.batch = append(r.batch[:0], data...)
			for {
				next := r.pending[last+1]
				if next == nil || len(r.batch)+len(next) > cap(r.batch) {
					break
				}
				r.batch = append(r.batch, next...)
				last++
			}
			data = r.batch
		}
		n, err := r.local.Write(data)
		if err == nil && n != len(data) {
			err = io.ErrShortWrite
		}
		if err != nil {
			r.failed = err
			return 0, err
		}
		for r.delivered < last {
			r.delivered++
			r.buffered -= len(r.pending[r.delivered])
			delete(r.pending, r.delivered)
		}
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
		if link := r.pipe; link != nil {
			var ack [ackSize]byte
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

func (r *downloadReceiver) receive(p []byte) error {
	if len(p) <= downloadPrefix || len(p) > datagramPayload-streamPrefix {
		return flowwire.ErrRecord
	}
	id := binary.BigEndian.Uint64(p)
	if id&parityBit == 0 {
		if len(p) > downloadPayload+downloadPrefix {
			return flowwire.ErrRecord
		}
		if err := r.deliver(p); err != nil {
			return err
		}
	}
	if r.parity == nil {
		r.parity = &parityWindow{expanded: r.expanded}
	}
	return r.parity.recover(p, r.deliver)
}

func (r *downloadReceiver) deliver(p []byte) error {
	delivered, err := r.accept(p, true)
	if err != nil {
		return err
	}
	id := binary.BigEndian.Uint64(p)
	// A repair outside the range of the next bitmap needs its own ACK.
	// Flush newer receipts first so they cannot be overwritten by the gap.
	reordered := id < r.highest
	if reordered && r.unreported > 0 {
		if err := r.flushAck(); err != nil {
			return err
		}
	}
	if id > r.highest {
		r.history <<= id - r.highest
		r.highest = id
	}
	r.history |= 1 << (r.highest - id)
	binary.BigEndian.PutUint64(r.ack[:], delivered)
	binary.BigEndian.PutUint64(r.ack[8:], id)
	binary.BigEndian.PutUint64(r.ack[16:], r.history>>(r.highest-id))
	r.unreported++
	if id <= 4 || reordered || delivered > id || r.unreported >= 8 {
		return r.flushAck()
	}
	return nil
}

func (r *downloadReceiver) flushAck() error {
	r.unreported = 0
	return r.pipe.write(r.ack[:])
}
