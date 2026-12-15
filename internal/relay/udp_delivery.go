package relay

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"continuity.local/continuity/internal/link"
	"continuity.local/continuity/internal/ports"
	"github.com/quic-go/quic-go/http3"
)

const (
	deliveryHeader  = link.UDPDeliveryHeader
	deliveryVersion = link.UDPDeliveryStream
)

// Datagram repair and ordered delivery use different readers. Require
// exactly one matching identifier for the latter on every attachment.
func requestedDelivery(h http.Header) (stream, valid bool) {
	values := h.Values(deliveryHeader)
	if len(values) == 0 {
		return false, true
	}
	if len(values) != 1 || values[0] != deliveryVersion || len(h.Values(repairHeader)) != 0 {
		return false, false
	}
	return true, true
}

// Only transport failures can retain a resumable socket. A release or a
// malformed packet ends this association. Never replay a partial record.
func (u *udpSession) readRecords(ctx context.Context, s *http3.Stream, a *udpAttachment, extra ports.Set, resumable bool) bool {
	interrupt := context.AfterFunc(ctx, func() { s.CancelRead(0); s.CancelWrite(0) })
	w := a.sender.records
	defer func() {
		interrupt()
		a.ready.Store(false)
		s.CancelRead(0)
		// A reply from a peer can be writing while the request ends.
		// Retire the writer before the HTTP handler closes the stream.
		w.closed.Store(true)
		if !w.mu.TryLock() {
			s.CancelWrite(0)
			w.mu.Lock()
		}
		w.mu.Unlock()
	}()
	var buf [maxPacket]byte
	for {
		kind, packet, err := readRecord(s, buf[:])
		if err != nil {
			return resumable && !errors.Is(err, errUDPRecord) && !errors.Is(err, io.ErrUnexpectedEOF)
		}
		switch kind {
		case recordRelease:
			return false
		case recordProbe:
			if !resumable {
				return false
			}
			if w.control(recordProbe, time.Second) != nil {
				return true
			}
		case recordData:
			dst, payload, ok := parseGrantedUDP(packet, extra)
			if !ok {
				return false
			}
			u.forward(a, dst, payload)
		}
	}
}
