package continuity

import (
	"crypto/rand"
	"errors"
	"io"
)

// The suffix contains a random seven-bit offset followed by zeros. Its
// entire contents are encrypted by TLS along with the message. Replays
// draw a new offset without changing the stored application data.
func padMessage(b []byte) []byte {
	var r [1]byte
	rand.Read(r[:])
	offset := r[0] & 127
	n := 127 - len(b)%128 + int(offset)
	return append(append(b, offset), make([]byte, n)...)
}

func readPadding(r io.Reader, size int) error {
	var buf [254]byte
	if _, err := io.ReadFull(r, buf[:1]); err != nil {
		return err
	}
	if buf[0] > 127 {
		return errors.New("invalid padding offset")
	}
	n := 127 - size%128 + int(buf[0])
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return err
	}
	for _, b := range buf[:n] {
		if b != 0 {
			return errors.New("invalid padding bytes")
		}
	}
	return nil
}
