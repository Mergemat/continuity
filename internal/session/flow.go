package session

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

// Credit covers queued data, including data awaiting the destination
// dial. Small frames also pay for queue entries. Neither a slow endpoint
// nor a burst of datagrams can stall the session's shared reader.
const (
	initialWindow = 2 << 20
	totalQueue    = 32 << 20
)

func cost(n int) int { return max(n, 256) }

type flow struct {
	session            *Session
	id                 uint32
	udp                bool
	ctx                context.Context
	cancel             context.CancelFunc
	mu                 sync.Mutex
	inbox              [][]byte
	credit, available  int
	ended, stopped     bool
	readable, writable chan struct{}
}

func newFlow(s *Session, id uint32, udp bool) *flow {
	ctx, cancel := context.WithCancel(s.ctx)
	return &flow{session: s, id: id, udp: udp, ctx: ctx, cancel: cancel, credit: initialWindow, available: initialWindow, readable: make(chan struct{}, 1), writable: make(chan struct{}, 1)}
}
func notify(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (f *flow) receive(m frame) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stopped {
		return true
	}
	switch m.kind {
	case reset:
		f.stopped = true
		f.cancel()
	case finish:
		if f.udp || f.ended {
			return false
		}
		f.ended = true
		notify(f.readable)
	case window:
		n := int(binary.BigEndian.Uint32(m.payload))
		if n <= 0 || n > initialWindow-f.credit {
			return false
		}
		f.credit += n
		notify(f.writable)
	case data:
		n := cost(len(m.payload))
		if f.ended || n > f.available || f.udp && len(m.payload) > maxDatagram {
			return false
		}
		if f.session.queued.Add(int64(n)) > totalQueue {
			f.session.queued.Add(-int64(n))
			return false
		}
		f.available -= n
		f.inbox = append(f.inbox, bytes.Clone(m.payload))
		notify(f.readable)
	default:
		return false
	}
	return true
}

func (f *flow) discard() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopped = true
	for _, b := range f.inbox {
		f.session.queued.Add(-int64(cost(len(b))))
	}
	f.inbox = nil
}

// Called for local failure only. A remote reset is terminal and never
// echoed. A saturated request queue must not deadlock the shared reader.
func (f *flow) abort() {
	f.mu.Lock()
	active := !f.stopped
	f.stopped = true
	f.mu.Unlock()
	f.cancel()
	if active {
		f.session.reject(f.id)
	}
}

func (s *Session) reject(id uint32) {
	select {
	case s.out <- frame{kind: reset, id: id}:
	case <-s.ctx.Done():
	default:
		// Both endpoints must agree which flows have closed. A peer that
		// will not drain bounded control traffic loses this session.
		s.cancel()
	}
}

func (f *flow) reserve(n int) error {
	for {
		f.mu.Lock()
		if f.credit >= n {
			f.credit -= n
			f.mu.Unlock()
			return f.ctx.Err()
		}
		f.mu.Unlock()
		select {
		case <-f.ctx.Done():
			return f.ctx.Err()
		case <-f.writable:
		}
	}
}

func (f *flow) source(r io.Reader) error {
	size := maxData
	if f.udp {
		size = maxDatagram + 1
	}
	buf := make([]byte, size)
	for f.ctx.Err() == nil {
		n, err := r.Read(buf)
		if n > 0 && (!f.udp || n <= maxDatagram) {
			if e := f.reserve(cost(n)); e != nil {
				return e
			}
			if e := f.session.send(f.ctx, frame{data, f.id, bytes.Clone(buf[:n])}); e != nil {
				return e
			}
		}
		if err != nil {
			if !f.udp && errors.Is(err, io.EOF) {
				return f.session.send(f.ctx, frame{kind: finish, id: f.id})
			}
			return err
		}
		if n == 0 && !f.udp {
			return io.ErrNoProgress
		}
	}
	return f.ctx.Err()
}

func (f *flow) sink(w io.Writer) error {
	returned := 0
	for f.ctx.Err() == nil {
		f.mu.Lock()
		if len(f.inbox) == 0 {
			ended := f.ended
			f.mu.Unlock()
			if ended {
				cw, ok := w.(interface{ CloseWrite() error })
				if !ok {
					return errFlow
				}
				return cw.CloseWrite()
			}
			select {
			case <-f.ctx.Done():
				return f.ctx.Err()
			case <-f.readable:
			}
			continue
		}
		b := f.inbox[0]
		f.inbox[0] = nil
		f.inbox = f.inbox[1:]
		f.mu.Unlock()
		n, err := w.Write(b)
		fee := cost(len(b))
		f.session.queued.Add(-int64(fee))
		if err != nil {
			return err
		}
		if n != len(b) {
			return io.ErrShortWrite
		}
		returned += fee
		if returned >= initialWindow/4 {
			f.mu.Lock()
			f.available += returned
			f.mu.Unlock()
			if err := f.session.send(f.ctx, frame{window, f.id, binary.BigEndian.AppendUint32(nil, uint32(returned))}); err != nil {
				return err
			}
			returned = 0
		}
	}
	return f.ctx.Err()
}

func (f *flow) bridge(c io.ReadWriteCloser) error {
	if f.ctx.Err() != nil {
		f.abort()
		return errFlow
	}
	stop := context.AfterFunc(f.ctx, func() { c.Close() })
	defer stop()
	sent := make(chan error, 1)
	go func() {
		err := f.source(c)
		if err != nil {
			f.abort()
		}
		sent <- err
	}()
	err := f.sink(c)
	if err != nil {
		f.abort()
	}
	return errors.Join(err, <-sent)
}
