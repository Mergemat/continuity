package relay

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/Mergemat/continuity/internal/flowwire"

	"github.com/quic-go/quic-go"
)

type flowStream interface {
	io.ReadWriteCloser
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
	SetWriteDeadline(time.Time) error
	CancelRead(quic.StreamErrorCode)
	CancelWrite(quic.StreamErrorCode)
}

func resetFlow(s flowStream) {
	s.CancelRead(1)
	s.CancelWrite(1)
}

func writeFlow(s flowStream, cover *flowwire.Cover, buf []byte, n int, fast bool) error {
	size := n + flowwire.Header
	total := min(len(buf), cover.Size(size))
	b, err := flowwire.Seal(buf, n, total)
	if err != nil {
		return err
	}
	if fast && size <= flowwire.FastLimit {
		// Padding alone must not push a real-time packet onto a reliable stream.
		if total > flowwire.FastLimit {
			b, err = flowwire.Seal(buf, n, flowwire.FastLimit)
			if err != nil {
				return err
			}
		}
		err = s.SendDatagram(b)
		if err == nil {
			return nil
		}
		var big *quic.DatagramTooLargeError
		if !errors.As(err, &big) {
			return err
		}
	}
	if err = s.SetWriteDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return err
	}
	sent, err := s.Write(b)
	if err != nil {
		return err
	}
	if sent != len(b) {
		return io.ErrShortWrite
	}
	return s.SetWriteDeadline(time.Time{})
}

// Flow's first flight is reliable in both directions. After the response,
// small independent datagrams can pass a delayed reliable record. The
// receiving application still gets complete packets, never fragments.
func pumpFlow(parent, connectionCtx context.Context, s flowStream, local io.ReadWriteCloser, udp bool, cover *flowwire.Cover, confirm func() error) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var once sync.Once
	abort := func() { once.Do(func() { cancel(); resetFlow(s); local.Close() }) }
	disconnect := context.AfterFunc(connectionCtx, abort)
	defer disconnect()
	stop := context.AfterFunc(ctx, abort)
	defer stop()
	ready := make(chan struct{})
	var workers sync.WaitGroup
	var first error
	var failed sync.Once
	work := func(f func() error) {
		workers.Go(func() {
			if err := f(); err != nil {
				failed.Do(func() { first = err })
				abort()
			}
		})
	}
	limit := flowwire.MaxPayload
	if udp {
		limit = flowwire.MaxPacket
	}
	work(func() error {
		size := flowwire.MaxWire
		if udp {
			size = flowwire.Header + flowwire.MaxPacket + 1
		}
		b := make([]byte, size)
		firstPacket := true
		for {
			payload := b[flowwire.Header:]
			// Allow one bounded record alongside OPEN. A batch of pending
			// uploads must leave connection credit for the remaining OPENs.
			if firstPacket && !udp && confirm != nil {
				payload = payload[:flowwire.MaxPacket]
			}
			n, err := local.Read(payload)
			if n > 0 && n <= limit {
				if e := writeFlow(s, cover, b, n, udp && !firstPacket); e != nil {
					return e
				}
				if firstPacket && confirm != nil {
					select {
					case <-ready:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				firstPacket = false
			}
			if err != nil {
				if err == io.EOF && !udp {
					return s.Close()
				}
				return err
			}
			if !udp && n == 0 {
				return io.ErrNoProgress
			}
		}
	})
	var putMu sync.Mutex
	put := func(b []byte) error {
		putMu.Lock()
		defer putMu.Unlock()
		n, e := local.Write(b)
		if e == nil && n != len(b) {
			return io.ErrShortWrite
		}
		return e
	}
	work(func() error {
		if confirm != nil {
			if err := confirm(); err != nil {
				return err
			}
		}
		close(ready)
		b := make([]byte, flowwire.MaxWire)
		for {
			data, err := flowwire.Read(s, b, limit)
			if err == io.EOF && !udp {
				if cw, ok := local.(interface{ CloseWrite() error }); ok {
					return cw.CloseWrite()
				}
				return io.ErrClosedPipe
			}
			if err != nil {
				return err
			}
			if err = put(data); err != nil {
				return err
			}
		}
	})
	if udp {
		work(func() error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-ready:
			}
			for {
				pkt, err := s.ReceiveDatagram(ctx)
				if err != nil {
					return err
				}
				if len(pkt) > flowwire.FastLimit {
					return flowwire.ErrRecord
				}
				b, err := flowwire.Decode(pkt, flowwire.MaxPacket)
				if err != nil {
					return err
				}
				if err = put(b); err != nil {
					return err
				}
			}
		})
	}
	workers.Wait()
	return first
}
