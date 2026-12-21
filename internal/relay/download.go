package relay

import (
	"encoding/binary"
	"io"
	"sync"
	"time"

	"github.com/Mergemat/continuity/internal/flowwire"
)

const (
	// A sequence number is local to one admitted TCP download. Retransmissions
	// keep the number, but datagramLink always uses a new packet counter.
	ackSize         = 24
	earlyReceipts   = 8
	ackBatch        = 8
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
	path        *flowPathConn
	sawUDP      bool
	reportedAt  time.Time // Published once through path.activeSlow.
	mu          sync.Mutex
	delivered   uint64
	pending     map[uint64][]byte
	buffered    int
	batch       []byte
	pipe        *downloadPipe
	ended       bool
	failed      error
	// Written only by the TLS reader. Measure the wait between reads,
	// excluding writes to the application and capping idle intervals.
	orderedBytes uint64
	lastWrite    time.Time
	readWait     time.Duration
	// Only the UDP reader updates receipt history.
	highest, history uint64
	ack              [ackSize]byte
	unreported       int
	oldestACK        uint64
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
	if packet {
		r.sawUDP = true
	} else if r.path != nil && r.sawUDP {
		// Publish once while this stream still owns the path. The next
		// request may arrive before cancellation reaches the relay.
		if r.reportedAt.IsZero() {
			if r.slowOrdered() {
				r.reportedAt = time.Now()
				r.path.activeSlow.Store(r)
			}
		} else if !r.slowOrdered() {
			r.path.activeSlow.CompareAndSwap(r, nil)
		}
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
	if len(data) > downloadPrefix {
		if !r.lastWrite.IsZero() {
			r.readWait += min(time.Since(r.lastWrite), time.Second)
		}
		r.orderedBytes += uint64(len(data) - downloadPrefix)
	}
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
	r.lastWrite = time.Now()
	return len(data), nil
}

// Called after both readers stop. A failed transfer needs evidence of
// delivery on both channels followed by prolonged slow TLS progress.
func (r *downloadReceiver) slowFailure() bool {
	return r.highest != 0 && r.slowOrdered()
}

func (r *downloadReceiver) slowOrdered() bool {
	return r.orderedBytes >= 64<<10 && r.readWait >= 4*time.Second &&
		r.orderedBytes < uint64(r.readWait/time.Millisecond)*128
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
	// Coalesce nearby reordered records into the same bitmap. Send
	// older repairs separately and flush before any pending receipt
	// would slide out of range.
	reordered := id < r.highest
	separate := reordered && (!r.deepHistory || id <= earlyReceipts || r.highest-id >= 32)
	if r.unreported > 0 && (separate || id >= r.oldestACK+64) {
		if err := r.flushAck(); err != nil {
			return err
		}
	}
	if id > r.highest {
		r.history <<= id - r.highest
		r.highest = id
	}
	r.history |= 1 << (r.highest - id)
	if r.unreported == 0 || id < r.oldestACK {
		r.oldestACK = id
	}
	if !separate {
		id = r.highest
	}
	binary.BigEndian.PutUint64(r.ack[:], delivered)
	binary.BigEndian.PutUint64(r.ack[8:], id)
	binary.BigEndian.PutUint64(r.ack[16:], r.history>>(r.highest-id))
	r.unreported++
	if id <= 4 || r.deepHistory && id <= earlyReceipts || separate || delivered > id || r.unreported >= ackBatch {
		return r.flushAck()
	}
	return nil
}

func (r *downloadReceiver) flushAck() error {
	r.unreported = 0
	return r.pipe.write(r.ack[:])
}
