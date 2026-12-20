package flowwire

import (
	"io"
	"sync"
)

// Large records are uncommon on short streams. Reuse only the extra
// storage for bulk transfers and wipe it before another stream gets it.
var largeRecord = sync.Pool{New: func() any { return new([MaxWire]byte) }}

// Copy forwards one Write per record, including when a single HTTP/2
// read contains several datagrams. It returns ErrFIN for an explicit
// response half-close and nil for the end of the request body.
func Copy(dst io.Writer, src io.Reader, limit int) error {
	buf := make([]byte, 4096)
	have, empty := 0, 0
	for {
		n, err := src.Read(buf[have:])
		p := buf[:have+n]
		for len(p) >= Header {
			size, e := recordSize(p)
			if e != nil {
				// The caller checks the HTTP body ends after FIN. Never
				// swallow a trailing byte or a transport error read here.
				if e == ErrFIN {
					if len(p) != Header {
						return ErrRecord
					}
					if err != nil && err != io.EOF {
						return err
					}
				}
				return e
			}
			if size > len(p) {
				if size > len(buf) {
					large := largeRecord.Get().(*[MaxWire]byte)
					defer func() {
						clear(large[:])
						largeRecord.Put(large)
					}()
					buf = large[:]
				}
				break
			}
			data, e := Decode(p[:size], limit)
			if e != nil {
				return e
			}
			written, e := dst.Write(data)
			if e != nil {
				return e
			}
			if written != len(data) {
				return io.ErrShortWrite
			}
			p = p[size:]
		}
		if err != nil {
			if err == io.EOF && len(p) == 0 {
				return nil
			}
			if err == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		if n == 0 {
			empty++
			if empty >= 100 {
				return io.ErrNoProgress
			}
		} else {
			empty = 0
		}
		// Only a partial record survives this read. After growing, this
		// also transfers the partial record to the new backing array.
		have = copy(buf, p)
	}
}
