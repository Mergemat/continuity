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
	return readPrefix(c, 40*time.Millisecond)
}

func readPrefix(c net.Conn, wait time.Duration) ([]byte, error) {
	if err := c.SetReadDeadline(time.Now().Add(wait)); err != nil {
		return nil, err
	}
	b := make([]byte, exchange.MaxPrefix)
	n, err := c.Read(b)
	// Never hold a complete handshake. A split TLS ClientHello cannot
	// produce any reply until the remaining record reaches the origin.
	if err == nil && n >= 6 && b[0] == 22 && b[1] == 3 && b[2] <= 3 && b[5] == 1 {
		want := 5 + int(b[3])*256 + int(b[4])
		if n < want && want <= len(b) && c.SetReadDeadline(time.Now().Add(3*time.Millisecond)) == nil {
			more, _ := io.ReadFull(c, b[n:want])
			n += more
		}
	}
	if reset := c.SetReadDeadline(time.Time{}); reset != nil {
		return nil, reset
	}
	if n > 0 {
		return b[:n], nil
	}
	// EOF only closes the local write half. A server-first protocol can
	// still send data to the peer after a half-close.
	if errors.Is(err, io.EOF) {
		return nil, nil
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
