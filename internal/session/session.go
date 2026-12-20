package session

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Mergemat/continuity/internal/capacity"
)

// Admit reserves one destination in the gateway's existing device budget.
// It runs on the reader and must not block. Dial runs separately. Release
// is called exactly once, even when the peer cancels during the dial.
type Admit func(netip.AddrPort, bool) (dial func(context.Context) (io.ReadWriteCloser, error), release func())

// Link owns one streaming HTTP request and response. Stop must interrupt
// both Read and Write. Recovery uses the peer’s last complete record.
type Link struct {
	Handshake time.Duration
	Reader    io.Reader
	Writer    io.Writer
	Stop      func()
}

type Session struct {
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	busy     bool
	history  history
	received atomic.Uint64
	pad      padding
	carry    frame
	admit    Admit
	out      chan frame
	slots    chan struct{}
	queued   atomic.Int64
	open     sync.Mutex
	mu       sync.Mutex
	closed   bool
	last     uint32
	flows    map[uint32]*flow
	workers  sync.WaitGroup
}

// New lives for the logical session, independent of individual sockets.
// With nil admission this side initiates flows and accepts no remote opens.
func New(ctx context.Context, admit Admit) *Session {
	life, cancel := context.WithCancel(ctx)
	s := &Session{ctx: life, cancel: cancel, done: make(chan struct{}), admit: admit,
		pad: padding{credit: initialPadding}, out: make(chan frame, 2*capacity.Max+32), slots: make(chan struct{}, 32), flows: make(map[uint32]*flow)}
	go func() {
		<-s.ctx.Done()
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		s.workers.Wait()
		s.history.close()
		close(s.done)
	}()
	return s
}

// Bind reserves one reader and writer and validates the other endpoint's
// receipt before accepting the new connection. Run or Release must follow.
type Binding struct {
	s       *Session
	pending int
}

func (s *Session) Bind(received uint64) *Binding {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.busy || s.ctx.Err() != nil {
		return nil
	}
	pending, ok := s.history.after(received)
	if !ok {
		return nil
	}
	s.workers.Add(1)
	s.busy = true
	return &Binding{s, pending}
}

func (a *Binding) Release() {
	s := a.s
	s.mu.Lock()
	s.busy = false
	s.mu.Unlock()
	s.workers.Done()
}

func (s *Session) Received() uint64 { return s.received.Load() }
func (s *Session) HasFlows() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.flows) != 0
}

// Run joins the physical reader and writer before permitting a replacement.
// Only an incomplete final record can be discarded. Once one is complete,
// the shared reader accounts for every frame before recording its receipt.
func (a *Binding) Run(ctx context.Context, l Link) {
	defer a.Release()
	s := a.s
	physical, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	var workers sync.WaitGroup
	var watch *progress
	if s.admit == nil {
		watch = newProgress(l.Handshake)
		workers.Go(func() { watch.watch(physical, s, cancel) })
	}
	workers.Go(func() {
		defer cancel()
		if err := s.read(physical, l.Reader, watch); errors.Is(err, errFrame) {
			s.cancel()
		}
	})
	workers.Go(func() {
		defer cancel()
		if a.pending > 0 {
			watch.arm(s)
			var scratch [maxRecord]byte
			for ; a.pending > 0; a.pending-- {
				if physical.Err() != nil {
					return
				}
				b := s.history.replay(a.pending, scratch[:])
				if b == nil {
					s.cancel()
					return
				}
				err := writeAll(l.Writer, b)
				clear(b)
				if err != nil {
					return
				}
			}
		}
		s.write(physical, l.Writer, watch)
	})
	<-physical.Done()
	l.Stop()
	workers.Wait()
}

func (s *Session) Close()                { s.cancel(); <-s.done }
func (s *Session) Done() <-chan struct{} { return s.done }
func (s *Session) Closing() bool         { return s.ctx.Err() != nil }

// Leave room for flow resets even when all payload slots are full.
// Keeping one FIFO ensures that a reset never overtakes its OPEN.
func (s *Session) send(ctx context.Context, f frame) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.ctx.Done():
		return net.ErrClosed
	case s.slots <- struct{}{}:
	}
	select {
	case <-ctx.Done():
		<-s.slots
		return ctx.Err()
	case <-s.ctx.Done():
		<-s.slots
		return net.ErrClosed
	case s.out <- f:
		return nil
	}
}

func (s *Session) dequeued(f frame) {
	if f.kind != reset && f.kind != ping && f.kind != pong {
		<-s.slots
	}
}

// Client opens are serialized only until their first frame is queued.
// Every subsequent byte, in both directions, is independently paced.
func (s *Session) Forward(ctx context.Context, c io.ReadWriteCloser, dst netip.AddrPort, udp bool) error {
	defer c.Close()
	if s.admit != nil || !dst.IsValid() || dst.Addr().Is4In6() || dst.Addr().Zone() != "" || dst.Port() == 0 {
		return errFrame
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	kind := openTCP
	if udp {
		kind = openUDP
	}
	s.open.Lock()
	s.mu.Lock()
	if s.closed || s.ctx.Err() != nil || s.last == ^uint32(0) {
		s.mu.Unlock()
		s.open.Unlock()
		return net.ErrClosed
	}
	s.last++
	f := s.attach(s.last, udp)
	s.mu.Unlock()
	addr := binary.BigEndian.AppendUint16(dst.Addr().AsSlice(), dst.Port())
	err := s.send(ctx, frame{kind, f.id, addr})
	s.open.Unlock()
	defer s.detach(f)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, f.cancel)
	defer stop()
	return f.bridge(c)
}

// attach requires s.mu. The owning worker removes its own entry after
// both copy directions have stopped, including on whole-session teardown.
func (s *Session) attach(id uint32, udp bool) *flow {
	f := newFlow(s, id, udp)
	s.flows[id] = f
	s.workers.Add(1)
	return f
}
func (s *Session) detach(f *flow) {
	f.cancel()
	s.mu.Lock()
	delete(s.flows, f.id)
	s.mu.Unlock()
	f.discard()
	s.workers.Done()
}

func (s *Session) accept(m frame) error {
	if s.admit == nil {
		return errFrame
	}
	n := len(m.payload) - 2
	ip, ok := netip.AddrFromSlice(m.payload[:n])
	dst := netip.AddrPortFrom(ip, binary.BigEndian.Uint16(m.payload[n:]))
	if !ok || ip.Is4In6() || dst.Port() == 0 {
		return errFrame
	}
	udp := m.kind == openUDP
	s.mu.Lock()
	if s.closed || m.id <= s.last {
		s.mu.Unlock()
		return errFrame
	}
	s.last = m.id
	dial, release := s.admit(dst, udp)
	if dial == nil {
		s.mu.Unlock()
		s.reject(m.id)
		return nil
	}
	f := s.attach(m.id, udp)
	s.mu.Unlock()
	go func() {
		defer s.detach(f)
		defer release()
		ctx, cancel := context.WithTimeout(f.ctx, 8*time.Second)
		c, err := dial(ctx)
		cancel()
		if err != nil {
			f.abort()
			return
		}
		defer c.Close()
		f.bridge(c)
	}()
	return nil
}

func (s *Session) dispatch(m frame) error {
	if m.kind == ping {
		if s.admit == nil || !s.signal(pong) {
			return errFrame
		}
		return nil
	}
	if m.kind == pong {
		if s.admit != nil {
			return errFrame
		}
		return nil
	}
	if m.kind == openTCP || m.kind == openUDP {
		return s.accept(m)
	}
	s.mu.Lock()
	f := s.flows[m.id]
	future := m.id > s.last
	s.mu.Unlock()
	if future {
		return errFrame
	}
	// A reset can cross bytes that were already written by the other end.
	// Flow numbers never repeat. Late data cannot attach to a new endpoint.
	if f != nil && !f.receive(m) {
		f.abort()
	}
	return nil
}

func (s *Session) read(ctx context.Context, r io.Reader, watch *progress) error {
	buf := make([]byte, maxRecord)
	for ctx.Err() == nil {
		b, err := readRecord(r, buf)
		if err != nil {
			return err
		}
		payload := 0
		for len(b) > 0 {
			f, rest, err := nextFrame(b)
			if err != nil {
				return err
			}
			if err = s.dispatch(f); err != nil {
				return err
			}
			if f.kind == data {
				payload += len(f.payload)
			}
			b = rest
		}
		s.received.Add(1)
		watch.download(s, payload)
	}
	return ctx.Err()
}

func (s *Session) write(ctx context.Context, w io.Writer, watch *progress) error {
	buf := make([]byte, maxRecord)
	for ctx.Err() == nil {
		first := s.carry
		if first.kind == 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case first = <-s.out:
				s.dequeued(first)
			}
		}
		s.carry = frame{}
		b := first.appendTo(buf[:recordHeader])
		hasData := first.application()
		// Only a small, isolated write starts a coalescing clock. A full
		// record never waits. Already queued frames are always batched.
		var until <-chan time.Time
		if len(b) < 2048 {
			until = time.After(gather)
		}
	batch:
		for len(b) < maxRecord-frameHeader {
			var next frame
			select {
			case next = <-s.out:
			default:
				if until == nil {
					break batch
				}
				select {
				case <-ctx.Done():
					break batch
				case <-until:
					break batch
				case next = <-s.out:
				}
			}
			s.dequeued(next)
			if len(b)+next.size() > maxRecord {
				s.carry = next
				break
			}
			b = next.appendTo(b)
			hasData = hasData || next.application()
			if len(b) >= 2048 {
				until = nil
			}
		}
		b = s.pad.seal(b)
		// Commit before writing. A failed Write may have delivered the
		// entire record, part of it or nothing. Only the peer can say.
		s.history.add(b)
		if hasData {
			watch.arm(s)
		}
		if err := writeAll(w, b); err != nil {
			return err
		}
	}
	return ctx.Err()
}

var errFlow = errors.New("session flow closed")
