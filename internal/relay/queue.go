package relay

import (
	"errors"
	"io"
	"net"
	"time"

	"github.com/Mergemat/continuity/exchange"
)

// This local-only ALPN changes the CONNECT acknowledgement for TCP/443:
// the companion has accepted a bounded write, and a later refusal closes
// the stream. Ordinary SOCKS clients retain end-to-end confirmation.
const queueALPN = "socks-queue/1"

func prefix(c net.Conn) ([]byte, error) {
	if err := c.SetReadDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
		return nil, err
	}
	b := make([]byte, exchange.MaxPrefix)
	n, err := c.Read(b)
	if reset := c.SetReadDeadline(time.Time{}); reset != nil {
		return nil, reset
	}
	if n > 0 {
		return b[:n], nil
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return nil, nil
	}
	if err == nil {
		err = io.ErrNoProgress
	}
	return nil, err
}
