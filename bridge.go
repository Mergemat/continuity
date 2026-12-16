package continuity

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// Endpoint allows the two directions of a local connection to end independently.
type Endpoint interface {
	io.ReadWriteCloser
	CloseWrite() error
}

const ackTag = ^uint32(0)

type packet struct {
	path  int
	ready bool
	ack   bool
	seq   uint64
	data  []byte
	err   error
}

func frame(seq uint64, data []byte, ack bool) []byte {
	b := make([]byte, 12+len(data))
	binary.BigEndian.PutUint64(b, seq)
	if ack {
		binary.BigEndian.PutUint32(b[8:], ackTag)
	} else {
		binary.BigEndian.PutUint32(b[8:], uint32(len(data)))
	}
	copy(b[12:], data)
	return b
}

func emit(ctx context.Context, ch chan<- packet, p packet) bool {
	select {
	case ch <- p:
		return true
	case <-ctx.Done():
		return false
	}
}

// Interrupt a blocked reader even if TCP teardown itself cannot complete.
func retire(c *tls.Conn) {
	c.NetConn().SetDeadline(time.Now())
	c.NetConn().Close()
}

func readPath(ctx context.Context, c io.Reader, index int, binding [32]byte, padding bool, out chan<- packet) error {
	var proof [32]byte
	if _, err := io.ReadFull(c, proof[:]); err != nil {
		return err
	}
	if !hmac.Equal(binding[:], proof[:]) {
		return errors.New("path binding mismatch")
	}
	if padding {
		if err := readPadding(c, len(proof)); err != nil {
			return err
		}
	}
	if !emit(ctx, out, packet{path: index, ready: true}) {
		return ctx.Err()
	}
	var header [12]byte
	for {
		if _, err := io.ReadFull(c, header[:]); err != nil {
			return err
		}
		n := binary.BigEndian.Uint32(header[8:])
		p := packet{path: index, seq: binary.BigEndian.Uint64(header[:]), ack: n == ackTag}
		if !p.ack {
			if n > blockSize {
				return errors.New("oversize frame")
			}
			p.data = make([]byte, n)
			if _, err := io.ReadFull(c, p.data); err != nil {
				return err
			}
		}
		if padding {
			if err := readPadding(c, len(header)+len(p.data)); err != nil {
				return err
			}
		}
		if !emit(ctx, out, p) {
			return ctx.Err()
		}
	}
}

func readLocal(ctx context.Context, c Endpoint, out chan<- packet) {
	var b [blockSize]byte
	seq := uint64(1)
	for {
		n, err := c.Read(b[:])
		if n > 0 {
			if !emit(ctx, out, packet{seq: seq, data: frame(seq, b[:n], false)}) {
				return
			}
			seq++
		}
		if err != nil {
			if err == io.EOF {
				emit(ctx, out, packet{seq: seq, data: frame(seq, nil, false)})
			} else {
				emit(ctx, out, packet{err: err})
			}
			return
		}
	}
}

// Local writes run separately from the protocol loop. A slow consumer
// cannot prevent acknowledgements for the opposite direction being read.
func writeLocal(ctx context.Context, c Endpoint, in <-chan packet, out chan<- packet) {
	for {
		select {
		case <-ctx.Done():
			return
		case p := <-in:
			var err error
			if len(p.data) == 0 {
				err = c.CloseWrite()
			} else {
				var n int
				n, err = c.Write(p.data)
				if n != len(p.data) && err == nil {
					err = io.ErrShortWrite
				}
			}
			if !emit(ctx, out, packet{seq: p.seq, err: err}) || err != nil || len(p.data) == 0 {
				return
			}
		}
	}
}

type direction struct {
	next, committed uint64
	final           bool
	hashes          [window][sha256.Size]byte
}

// accept checks records already queued as well as those delivered. The
// receiver never enqueues two copies when a change races a local write.
func (d *direction) accept(p packet, queue chan<- packet) error {
	sum := sha256.Sum256(p.data)
	if p.seq != 0 && p.seq < d.next && d.next-p.seq <= window && d.hashes[p.seq%window] == sum {
		return nil
	}
	if d.final || p.seq != d.next || p.seq-d.committed > window {
		return errors.New("invalid sequence or receive window")
	}
	d.hashes[p.seq%window] = sum
	d.next++
	d.final = len(p.data) == 0
	queue <- p // At most window uncommitted records.
	return nil
}

// Bridge owns the local endpoint and both handshaken TLS connections.
// It forwards one interactive stream in both directions until both peers
// finish, the caller cancels, or neither path can make progress.
func (p Pair) Bridge(parent context.Context, local Endpoint) error {
	return p.bridge(parent, local, false, false)
}

func (p Pair) bridge(parent context.Context, local Endpoint, h2, server bool) error {
	ctx, cancel := context.WithCancel(parent)
	var streams [2]*httpStream
	defer func() {
		for _, s := range streams {
			if s != nil {
				s.finish()
			}
		}
	}()
	var workers sync.WaitGroup
	closeAll := sync.OnceFunc(func() {
		for _, c := range []*tls.Conn{p.Primary, p.Standby} {
			if c != nil {
				retire(c)
			}
		}
		local.Close()
	})
	stop := context.AfterFunc(ctx, closeAll)
	defer func() { stop(); cancel(); closeAll(); workers.Wait() }()
	proof, err := p.binding()
	if err != nil {
		return err
	}
	domain := "continuity-duplex-v1\x00"
	if p.Padding {
		domain = "continuity-duplex-padded-v1\x00"
	}

	links := [2]*tls.Conn{p.Primary, p.Standby}
	if h2 {
		domain = "http2-" + domain
		var setup sync.WaitGroup
		var failures [2]error
		stopSetup := time.AfterFunc(p.Timeout, cancel)
		for i, c := range links {
			setup.Go(func() {
				streams[i], failures[i] = openHTTP(ctx, c, server)
				if failures[i] != nil {
					cancel()
				}
			})
		}
		setup.Wait()
		stopSetup.Stop()
		if err := errors.Join(failures[:]...); err != nil {
			return err
		}
	}
	send := func(i int, b []byte) error {
		if p.Padding {
			b = padMessage(b)
		}
		if h2 {
			return streams[i].write(links[i], p.Timeout, b)
		}
		return sendRecord(links[i], p.Timeout, b)
	}
	binding := sha256.Sum256(append([]byte(domain), proof...))
	ended := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
	incoming := make(chan packet, 2*window+4)
	outbound := make(chan packet)
	toLocal := make(chan packet, window)
	delivered := make(chan packet, window)
	workers.Go(func() { readLocal(ctx, local, outbound) })
	workers.Go(func() { writeLocal(ctx, local, toLocal, delivered) })
	var failed [2]error
	var ready [2]bool
	for i, c := range links {
		workers.Go(func() {
			defer close(ended[i])
			var source io.Reader = c
			if h2 {
				source = streams[i].body
			}
			err := readPath(ctx, source, i, binding, p.Padding, incoming)
			emit(ctx, incoming, packet{path: i, err: err})
		})
	}
	for i, c := range links {
		if err := send(i, binding[:]); err != nil {
			failed[i] = err
			retire(c)
		}
	}

	var pending [window][]byte
	head, tail := uint64(1), uint64(1)
	rx := direction{next: 1}
	var sentFinal bool
	var replay uint64 // Next outstanding sequence to resend on the standby.
	path := 0
	active := false
	deadline := time.NewTimer(p.Timeout)
	defer deadline.Stop()
	// One owner advances all sequence numbers. Only progress on outstanding
	// data resets the timer, never inbound traffic on the other direction.
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if failed[path] != nil {
			if path == 1 {
				return fmt.Errorf("both paths unavailable: %w", errors.Join(failed[0], failed[1]))
			}
			retire(links[0])
			path = 1
			active = false
			deadline.Reset(p.Timeout)
			continue
		}
		write := func(b []byte) bool {
			failed[path] = send(path, b)
			return failed[path] == nil
		}
		if !active && ready[path] {
			active = true
			if path == 1 {
				// Even an idle sender has to notify its peer to move both directions.
				if !write(frame(rx.committed, nil, true)) {
					continue
				}
				replay = head
			}
			deadline.Reset(p.Timeout)
		}
		// A failed final ACK must be retried on the standby before
		// either direction can be considered complete.
		if active && sentFinal && head == tail && rx.final && rx.committed+1 == rx.next {
			if h2 {
				// Server Flush can return while the final ACK is still in the
				// transport buffer. Stop the request reader, end the response,
				// and let the client retire its socket after receiving the ACK.
				if server {
					streams[path].body.Close()
				}
				deadline.Reset(p.Timeout)
				select {
				case <-ended[path]:
				case <-ctx.Done():
					return ctx.Err()
				case <-deadline.C:
					return errors.New("HTTP exchange did not finish")
				}
				if server {
					streams[path].finish()
					select {
					case <-streams[path].closed:
					case <-ctx.Done():
						return ctx.Err()
					case <-deadline.C:
						return errors.New("HTTP peer did not finish")
					}
				}
			}
			return nil
		}
		var src <-chan packet
		var timeout <-chan time.Time
		// A payload write can take a sizable part of the progress budget.
		// With data outstanding, service queued peer records and local
		// completions before another write. Both directions need their ACKs.
		if active && (head == tail || len(incoming) == 0 && len(delivered) == 0) {
			if replay != 0 {
				// An ACK on the new path can cover data delivered on the old one.
				replay = max(replay, head)
				if replay < tail {
					select {
					case <-deadline.C:
						failed[path] = errors.New("path progress timeout")
					default:
						write(pending[replay%window])
						replay++
					}
					continue
				}
				replay = 0
			}
			if !sentFinal && tail-head < window {
				src = outbound
			}
		}
		if !active || head < tail {
			timeout = deadline.C
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout:
			failed[path] = errors.New("path progress timeout")
		case pkt := <-src:
			if pkt.err != nil {
				return pkt.err
			}
			if head == tail {
				deadline.Reset(p.Timeout)
			}
			pending[tail%window] = pkt.data
			tail++
			sentFinal = len(pkt.data) == 12
			write(pkt.data)
		case complete := <-delivered:
			if complete.err != nil {
				return complete.err
			}
			rx.committed = complete.seq
			if active {
				write(frame(rx.committed, nil, true))
			}
		case pkt := <-incoming:
			if pkt.path < path || failed[pkt.path] != nil {
				continue
			}
			if pkt.err != nil {
				failed[pkt.path] = pkt.err
				continue
			}
			if pkt.ready {
				ready[pkt.path] = true
				continue
			}
			if pkt.path > path {
				failed[path] = errors.New("peer switched paths")
			}
			if pkt.ack {
				if pkt.seq >= tail {
					return errors.New("acknowledgement beyond sent data")
				}
				if pkt.seq >= head {
					for head <= pkt.seq {
						pending[head%window] = nil
						head++
					}
					deadline.Reset(p.Timeout)
				}
				continue
			}
			if err := rx.accept(pkt, toLocal); err != nil {
				return err
			}
			if pkt.seq <= rx.committed && pkt.path == path {
				write(frame(rx.committed, nil, true))
			}
		}
	}
}
