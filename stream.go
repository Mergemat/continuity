// Package continuity experiments with moving an ordered byte stream over two
// authenticated paths. Bridge supports full duplex and TCP half-close.
package continuity

import (
	"bytes"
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

// A 1 MiB sliding window keeps large transfers moving without waiting a
// full round trip for each record. A zero length marks end of stream.
const (
	blockSize = 64 << 10
	window    = 16
)

// Pair carries a single transfer between two peers. Both sides must
// agree on the path order. Timeout bounds each network operation on the
// sender and each acknowledgement write on the receiver.
type Pair struct {
	Primary, Standby *tls.Conn
	Timeout          time.Duration
	// Padding groups message sizes in Bridge. Both ends must agree.
	// Send and Receive retain their original finite-stream format.
	Padding bool
}

var errIdentity = errors.New("continuity needs two verified TLS 1.3 connections to the same peer")

// Bind the two TLS sessions even when many concurrent transfers use the
// same certificate. A different pairing produces a different proof.
// The caller completes both handshakes with mutual verification first.
func (p Pair) binding() ([]byte, error) {
	if p.Timeout <= 0 || p.Primary == nil || p.Standby == nil || p.Primary == p.Standby {
		return nil, errIdentity
	}
	h := sha256.New()
	var leaf []byte
	for _, c := range []*tls.Conn{p.Primary, p.Standby} {
		state := c.ConnectionState()
		if !state.HandshakeComplete || state.Version != tls.VersionTLS13 || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
			return nil, errIdentity
		}
		if leaf != nil && !bytes.Equal(leaf, state.PeerCertificates[0].Raw) {
			return nil, errIdentity
		}
		leaf = state.PeerCertificates[0].Raw
		key, err := state.ExportKeyingMaterial("EXPORTER-Continuity-v1", nil, 32)
		if err != nil {
			return nil, err
		}
		h.Write(key)
	}
	return h.Sum(nil), nil
}

func (p Pair) close() {
	// Both paths are dedicated to this transfer. Do not block shutdown on
	// a TLS close notification from a failed path.
	for _, c := range []*tls.Conn{p.Primary, p.Standby} {
		if c != nil {
			c.NetConn().Close()
		}
	}
}

func sendRecord(c *tls.Conn, timeout time.Duration, frame []byte) error {
	if err := c.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	_, err := c.Write(frame)
	return err
}

func acknowledge(c *tls.Conn, timeout time.Duration, seq uint64) error {
	if err := c.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	var ack [8]byte
	if _, err := io.ReadFull(c, ack[:]); err != nil {
		return err
	}
	if binary.BigEndian.Uint64(ack[:]) != seq {
		return errors.New("unexpected acknowledgement")
	}
	return nil
}

// Send owns both connections and consumes a finite source. Keep a ring
// of unacknowledged records so recovery never needs to seek the source.
// Timeout bounds each network operation, not reads from src.
func (p Pair) Send(src io.Reader) error {
	defer p.close()
	proof, err := p.binding()
	if err != nil {
		return err
	}
	c := p.Primary
	var pending [window][]byte
	head, tail := uint64(1), uint64(1)
	var sourceErr error
	finished := false
	failover := func(cause error) error {
		if c == p.Standby {
			return fmt.Errorf("standby: %w", cause)
		}
		c.NetConn().Close()
		c = p.Standby
		if err := sendRecord(c, p.Timeout, proof); err != nil {
			return errors.Join(cause, err)
		}
		for i := head; i < tail; i++ {
			if err := sendRecord(c, p.Timeout, pending[i%window]); err != nil {
				return errors.Join(cause, err)
			}
		}
		return nil
	}
	if err := sendRecord(c, p.Timeout, proof); err != nil {
		if err := failover(err); err != nil {
			return err
		}
	}
	for !finished || head < tail {
		for !finished && tail-head < window {
			frame := pending[tail%window]
			if frame == nil {
				frame = make([]byte, 12+blockSize)
			}
			n := 0
			if sourceErr == nil {
				n, sourceErr = src.Read(frame[12:cap(frame)])
				if n == 0 && sourceErr == nil {
					return io.ErrNoProgress
				}
			}
			if n == 0 {
				if sourceErr != io.EOF {
					return sourceErr
				}
				finished = true
			}
			binary.BigEndian.PutUint64(frame[:8], tail)
			binary.BigEndian.PutUint32(frame[8:12], uint32(n))
			frame = frame[:12+n]
			pending[tail%window] = frame
			tail++
			if err := sendRecord(c, p.Timeout, frame); err != nil {
				if err := failover(err); err != nil {
					return err
				}
			}
		}
		if err := acknowledge(c, p.Timeout, head); err != nil {
			if err := failover(err); err != nil {
				return err
			}
			continue
		}
		head++
	}
	return nil
}

type sink struct {
	mu       sync.Mutex
	next     uint64
	recent   [window][sha256.Size]byte
	finished bool
	dst      io.Writer
	err      error
}

// A receiver that wrote a block but lost the acknowledgement must never
// write it a second time. A partial local write is fatal on both paths.
func (s *sink) commit(seq uint64, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	sum := sha256.Sum256(data)
	if seq != 0 && seq < s.next && s.next-seq <= window && s.recent[seq%window] == sum {
		return nil
	}
	if seq != s.next || s.finished {
		return errors.New("invalid or conflicting block")
	}
	if len(data) > 0 {
		n, err := s.dst.Write(data)
		if err == nil && n != len(data) {
			err = io.ErrShortWrite
		}
		if err != nil {
			s.err = err
			return err
		}
	}
	s.finished = len(data) == 0
	s.recent[seq%window] = sum
	s.next++
	return nil
}

func (p Pair) receivePath(c *tls.Conn, proof []byte, s *sink) error {
	var got [sha256.Size]byte
	if _, err := io.ReadFull(c, got[:]); err != nil {
		return err
	}
	if !hmac.Equal(got[:], proof) {
		return errors.New("wrong path binding")
	}
	// A TCP close from the abandoned sender may never reach us. Retire
	// the old path only after authenticating the replacement.
	if c == p.Standby {
		p.Primary.NetConn().Close()
	}
	var header [12]byte
	buf := make([]byte, blockSize)
	for {
		if _, err := io.ReadFull(c, header[:]); err != nil {
			return err
		}
		n := binary.BigEndian.Uint32(header[8:])
		if n > blockSize {
			return errors.New("oversized block")
		}
		if _, err := io.ReadFull(c, buf[:n]); err != nil {
			return err
		}
		if err := s.commit(binary.BigEndian.Uint64(header[:8]), buf[:n]); err != nil {
			return err
		}
		if err := c.SetWriteDeadline(time.Now().Add(p.Timeout)); err != nil {
			return err
		}
		if _, err := c.Write(header[:8]); err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
	}
}

// Receive owns both connections. The caller bounds the lifetime of the
// transfer, including idle reads, with ctx. The destination must not block
// indefinitely. A failed transfer can leave a prefix in the destination.
func (p Pair) Receive(ctx context.Context, dst io.Writer) error {
	defer p.close()
	proof, err := p.binding()
	if err != nil {
		return err
	}
	s := &sink{next: 1, dst: dst}
	done := make(chan error, 2)
	for _, conn := range []*tls.Conn{p.Primary, p.Standby} {
		go func() {
			err := p.receivePath(conn, proof, s)
			conn.NetConn().Close()
			done <- err
		}()
	}
	// Keep the standby available even after the final acknowledgement:
	// the sender may have missed it. Send closes both paths on return.
	stop := context.AfterFunc(ctx, p.close)
	defer stop()
	err1, err2 := <-done, <-done
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if s.err != nil {
		return s.err
	}
	if s.finished {
		return nil
	}
	return errors.Join(err1, err2)
}
