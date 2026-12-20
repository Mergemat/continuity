package relay

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net/http"
	"time"

	"github.com/Mergemat/continuity/internal/flowwire"
)

type downloadAck struct{ delivered, seen uint64 }
type downloadSender struct {
	// Only the UDP receiver touches the challenge state.
	challenge [16]byte
	issued    time.Time
	confirmed bool
	ready     chan *datagramLink
	acks      chan downloadAck
}

func newDownloadSender() *downloadSender {
	return &downloadSender{ready: make(chan *datagramLink, 1), acks: make(chan downloadAck, 128)}
}

func (s *downloadSender) control(l *datagramLink, p []byte) {
	if !s.confirmed {
		if len(p) == 0 && s.issued.IsZero() {
			var b [datagramPayload]byte
			rand.Read(s.challenge[:])
			copy(b[downloadPrefix:], s.challenge[:])
			s.issued = time.Now()
			l.write(b[:])
		} else if len(p) == 16 && !s.issued.IsZero() && time.Since(s.issued) < datagramLease && [16]byte(p) == s.challenge {
			s.confirmed = true
			s.ready <- l
		}
		return
	}
	if len(p) == 16 {
		a := downloadAck{binary.BigEndian.Uint64(p), binary.BigEndian.Uint64(p[8:])}
		select {
		case s.acks <- a:
		default:
		}
	}
}

type downloadSegment struct {
	data              []byte
	size              int
	sent              time.Time
	received, retried bool
}

// The sending goroutine owns the window. Records stay here until the Mac
// reports a contiguous write, even when a selective ACK arrived earlier.
type downloadFlight struct {
	link                      *datagramLink
	slots                     []downloadSegment
	base, next                uint64
	outstanding, buffered     int
	window, threshold, credit int
	recoveryEnd               uint64
	srtt, variation           time.Duration
}

func (f *downloadFlight) slot(id uint64) *downloadSegment { return &f.slots[id%downloadWindow] }

func (f *downloadFlight) timeout() time.Duration {
	if f.srtt == 0 {
		return time.Second
	}
	return min(3*time.Second, max(200*time.Millisecond, f.srtt+max(4*f.variation, f.srtt/2)))
}

func (f *downloadFlight) push(p []byte) error {
	slot := f.slot(f.next)
	slot.data = append(slot.data[:0], make([]byte, downloadPrefix)...)
	binary.BigEndian.PutUint64(slot.data, f.next)
	slot.data = append(slot.data, p...)
	slot.size = len(p)
	f.buffered += len(p)
	f.outstanding++
	slot.sent = time.Now()
	slot.received, slot.retried = false, false
	f.next++
	return f.link.write(slot.data)
}

// Network credit and delivery credit are distinct. A packet waiting at
// the client for an earlier TLS record no longer occupies the network,
// but it stays inside the bounded reorder window until the app accepts it.
func (f *downloadFlight) received(id uint64, slot *downloadSegment) {
	if slot.received {
		return
	}
	slot.received = true
	f.outstanding--
	if id <= f.recoveryEnd || f.window >= downloadWindow {
		return
	}
	f.credit++
	if f.window < f.threshold || f.credit >= f.window {
		f.window++
		f.credit = 0
	}
}

func (f *downloadFlight) acknowledge(a downloadAck) error {
	if a.seen >= f.next || a.delivered >= f.next {
		return nil
	}
	if a.seen >= f.base && f.slot(a.seen).data != nil {
		seen := f.slot(a.seen)
		if !seen.received && !seen.retried {
			elapsed := time.Since(seen.sent)
			if f.srtt == 0 {
				f.srtt = elapsed
				f.variation = elapsed / 2
			} else {
				f.variation = (3*f.variation + (elapsed - f.srtt).Abs()) / 4
				f.srtt = (7*f.srtt + elapsed) / 8
			}
		}
		f.received(a.seen, seen)
	}
	for f.base < f.next {
		slot := f.slot(f.base)
		if slot.data == nil {
			f.buffered -= slot.size
			f.base++
			continue
		}
		if f.base > a.delivered {
			break
		}
		f.received(f.base, slot)
		f.buffered -= slot.size
		f.base++
	}
	// Repair a gap only after three later packets arrived. Count actual
	// acknowledgements, not the distance of a single reordered packet.
	if a.seen < f.base+3 {
		return nil
	}
	later := 0
	for id := a.seen; id >= f.base; id-- {
		slot := f.slot(id)
		if slot.data == nil {
			continue
		}
		if slot.received {
			later++
			continue
		}
		if slot.retried || later < 3 {
			continue
		}
		if id > f.recoveryEnd {
			f.window = max(2, f.window/2)
			f.threshold = f.window
			f.recoveryEnd = f.next - 1
			f.credit = 0
		}
		slot.retried = true
		slot.sent = time.Now()
		if err := f.link.write(slot.data); err != nil {
			return err
		}
	}
	return nil
}

type downloadBlock struct {
	data [flowwire.MaxPayload]byte
	n    int
	err  error
}

// Keep reading the destination independent of ACKs. A quiet upstream
// must not prevent timeout recovery of the final packet of a response.
func (s *downloadSender) copy(ctx context.Context, local io.ReadWriteCloser, w io.Writer, ctl *http.ResponseController, conn *connection) error {
	ctx, cancel := context.WithCancel(ctx)
	blocks := make(chan *downloadBlock)
	recycle := make(chan *downloadBlock, 2)
	recycle <- new(downloadBlock)
	recycle <- new(downloadBlock)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			var b *downloadBlock
			select {
			case <-ctx.Done():
				return
			case b = <-recycle:
			}
			b.n, b.err = local.Read(b.data[:flowwire.MaxPayload-downloadPrefix])
			last := b.err != nil
			select {
			case <-ctx.Done():
				return
			case blocks <- b:
			}
			if last {
				return
			}
		}
	}()
	var wire [flowwire.MaxWire]byte
	remaining := initialBurst
	stream := func(id uint64, data []byte) error {
		if len(data) > remaining && conn.queue != nil {
			if err := conn.queue.yield(ctx); err != nil {
				return err
			}
		}
		remaining = max(0, remaining-len(data))
		p := wire[flowwire.Header:]
		binary.BigEndian.PutUint64(p, id)
		copy(p[downloadPrefix:], data)
		if err := ctl.SetWriteDeadline(time.Now().Add(15 * time.Second)); err != nil {
			return err
		}
		if _, err := writeFlow(w, conn.cover, wire[:], downloadPrefix+len(data)); err != nil {
			return err
		}
		if err := ctl.Flush(); err != nil {
			return err
		}
		return ctl.SetWriteDeadline(time.Time{})
	}
	err := s.transfer(ctx, blocks, recycle, stream)
	cancel()
	if err != nil {
		local.Close()
	}
	<-done
	return err
}

func (s *downloadSender) transfer(ctx context.Context, blocks <-chan *downloadBlock, recycle chan<- *downloadBlock, stream func(uint64, []byte) error) error {
	f := downloadFlight{next: 1, base: 1, window: 10, threshold: downloadWindow}
	ready := s.ready
	var acks <-chan downloadAck
	fallback := func() error {
		for f.base < f.next {
			if f.slot(f.base).data == nil {
				f.base++
				continue
			}
			if err := stream(f.base, f.slot(f.base).data[downloadPrefix:]); err != nil {
				return err
			}
			f.base++
		}
		f.link = nil
		f.slots = nil
		acks = nil
		return nil
	}
	acknowledge := func(ack downloadAck) error {
		if err := f.acknowledge(ack); err != nil {
			return fallback()
		}
		return nil
	}
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	var current *downloadBlock
	var data []byte
	var total int
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// A TLS write may have blocked longer than the packet timeout. Apply
		// already queued acknowledgements before retiring a healthy UDP path.
		for n := len(acks); n > 0 && acks != nil; n-- {
			if err := acknowledge(<-acks); err != nil {
				return err
			}
		}
		if current != nil {
			if len(data) > 0 {
				if f.link == nil {
					if err := stream(f.next, data); err != nil {
						return err
					}
					f.next++
					f.base = f.next
					data = nil
					continue
				}
				room := f.next-f.base < downloadWindow && f.buffered+len(data) <= downloadBytes
				if room && f.outstanding < f.window {
					n := min(len(data), downloadPayload)
					err := f.push(data[:n])
					data = data[n:]
					if err != nil {
						if e := fallback(); e != nil {
							return e
						}
					}
					continue
				}
				// A full UDP congestion window should not idle the TCP socket.
				// Small transfers stay independent of a stalled TCP download.
				if room && total > initialBurst {
					if err := stream(f.next, data); err != nil {
						return err
					}
					*f.slot(f.next) = downloadSegment{size: len(data)}
					f.next++
					f.buffered += len(data)
					data = nil
					continue
				}
			} else if current.err == nil {
				if current.n == 0 {
					return io.ErrNoProgress
				}
				recycle <- current
				current = nil
			} else if current.err != io.EOF {
				return current.err
			} else if f.base == f.next {
				return stream(f.next, nil)
			}
		}
		var source <-chan *downloadBlock
		if current == nil {
			source = blocks
		}
		var timeout <-chan time.Time
		if f.base < f.next {
			oldest := f.slot(f.base)
			wait := f.timeout()
			if oldest.received {
				// The missing prefix is on TLS. Give it time to drain. Bound the
				// wait even when the cumulative acknowledgement itself was lost.
				wait = max(wait, 2*time.Second)
			}
			timer.Reset(time.Until(oldest.sent.Add(wait)))
			timeout = timer.C
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case current = <-source:
			data = current.data[:current.n]
			total += len(data)
		case f.link = <-ready:
			ready = nil
			acks = s.acks
			f.slots = make([]downloadSegment, downloadWindow)
		case ack := <-acks:
			if err := acknowledge(ack); err != nil {
				return err
			}
		case <-timeout:
			if err := fallback(); err != nil {
				return err
			}
		}
	}
}
