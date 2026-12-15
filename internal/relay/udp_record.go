package relay

import (
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

const (
	recordRelease byte = iota
	recordProbe
	recordData
)

var errUDPRecord = errors.New("invalid UDP record")

// A record carries a whole SOCKS UDP packet. The receiver still applies
// address and port policy. Datagram fragments and repair frames are invalid.
func validRecordPacket(p []byte) bool {
	return len(p) >= 11 && len(p) <= maxPacket && p[0]|p[1]|p[2] == 0
}

// readRecord borrows buf for framing and returns data in buf[:n]. Any error
// ends the stream. EOF is clean only at a record boundary.
func readRecord(r io.Reader, buf []byte) (kind byte, p []byte, err error) {
	if len(buf) == 0 {
		return 0, nil, io.ErrShortBuffer
	}
	if _, err = io.ReadFull(r, buf[:1]); err != nil {
		return 0, nil, err
	}
	kind = buf[0]
	switch kind {
	case recordRelease, recordProbe:
		return kind, nil, nil
	case recordData:
	default:
		return 0, nil, errUDPRecord
	}
	if len(buf) < 2 {
		return 0, nil, io.ErrShortBuffer
	}
	if err = readRecordBody(r, buf[:2]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(buf))
	if n < 11 || n > maxPacket {
		return 0, nil, errUDPRecord
	}
	if n > len(buf) {
		return 0, nil, io.ErrShortBuffer
	}
	p = buf[:n]
	if err = readRecordBody(r, p); err != nil {
		return 0, nil, err
	}
	if !validRecordPacket(p) {
		return 0, nil, errUDPRecord
	}
	return kind, p, nil
}

func readRecordBody(r io.Reader, p []byte) error {
	_, err := io.ReadFull(r, p)
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

type recordWriter struct {
	stream interface {
		io.Writer
		SetWriteDeadline(time.Time) error
	}
	mu     sync.Mutex
	closed atomic.Bool
	frame  [3 + maxPacket]byte
}

func (w *recordWriter) send(packet []byte) error {
	if !validRecordPacket(packet) {
		return errUDPRecord
	}
	return w.write(recordData, packet, 3*time.Second)
}

func (w *recordWriter) control(kind byte, wait time.Duration) error {
	if kind != recordRelease && kind != recordProbe {
		return errUDPRecord
	}
	return w.write(kind, nil, wait)
}

// Serialize the deadline with its write. A partial record can never be
// resumed or followed by another record, even if the transport recovers.
func (w *recordWriter) write(kind byte, packet []byte, wait time.Duration) error {
	if w.closed.Load() {
		return io.ErrClosedPipe
	}
	if kind == recordRelease {
		// Shutdown is best effort. Let the owner close a blocked stream
		// instead of queueing a release behind an outstanding data write.
		if w.closed.Swap(true) || !w.mu.TryLock() {
			return io.ErrClosedPipe
		}
	} else {
		w.mu.Lock()
		if w.closed.Load() {
			w.mu.Unlock()
			return io.ErrClosedPipe
		}
	}
	defer w.mu.Unlock()
	w.frame[0] = kind
	p := w.frame[:1]
	if kind == recordData {
		binary.BigEndian.PutUint16(w.frame[1:3], uint16(len(packet)))
		copy(w.frame[3:], packet)
		p = w.frame[:3+len(packet)]
	}
	err := w.stream.SetWriteDeadline(time.Now().Add(wait))
	if err == nil {
		var n int
		n, err = w.stream.Write(p)
		if err == nil && n != len(p) {
			err = io.ErrShortWrite
		}
		if err == nil {
			err = w.stream.SetWriteDeadline(time.Time{})
		}
	}
	if err != nil {
		w.closed.Store(true)
	}
	return err
}
