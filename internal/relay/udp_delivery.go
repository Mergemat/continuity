package relay

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/Mergemat/continuity/internal/link"
	"github.com/Mergemat/continuity/internal/ports"
)

const (
	deliveryHeader  = link.UDPDeliveryHeader
	deliveryVersion = link.UDPDeliveryStream
	deliveryH2      = link.UDPDeliveryH2
)

// Datagram repair and ordered delivery use different readers. Require
// exactly one matching identifier for the latter on every attachment.
func requestedDelivery(h http.Header) (stream, valid bool) {
	return checkDelivery(h, deliveryVersion)
}

func checkDelivery(h http.Header, want string) (stream, valid bool) {
	values := h.Values(deliveryHeader)
	if len(values) == 0 {
		return false, true
	}
	if len(values) != 1 || values[0] != want || len(h.Values(repairHeader)) != 0 {
		return false, false
	}
	return true, true
}

// Only transport failures can retain a resumable socket. A release or a
// malformed packet ends this association. Never replay a partial record.
func (u *udpSession) readRecords(ctx context.Context, s io.Reader, a *udpAttachment, extra ports.Set, resumable bool, interruptRead func()) bool {
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { interruptRead(); close(interrupted) })
	w := a.sender.records
	defer func() {
		if stop() {
			interruptRead()
		} else {
			<-interrupted
		}
		a.ready.Store(false)
		// A reply from a peer can be writing while the request ends.
		// Retire the writer before the HTTP handler closes the stream.
		w.closed.Store(true)
		// Record writes have a finite deadline on both transports.
		w.mu.Lock()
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
