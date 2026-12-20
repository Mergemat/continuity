package relay

import "io"

// HTTP/2 flushes each request body read. Send OPEN and any immediately
// available first record in one read, without waiting for an application
// that expects the server to speak first. The pipe retains backpressure.
type openingReader struct {
	*io.PipeReader
	prefix []byte
	first  <-chan struct{}
}

type openingWriter struct {
	*io.PipeWriter
	first chan struct{}
}

func openingPipe(prefix []byte) (*openingReader, *openingWriter) {
	r, w := io.Pipe()
	first := make(chan struct{})
	return &openingReader{r, prefix, first}, &openingWriter{w, first}
}

func (r *openingReader) Read(p []byte) (int, error) {
	if len(r.prefix) == 0 {
		return r.PipeReader.Read(p)
	}
	n := copy(p, r.prefix)
	r.prefix = r.prefix[n:]
	if n == len(p) {
		return n, nil
	}
	select {
	case <-r.first:
		m, err := r.PipeReader.Read(p[n:])
		return n + m, err
	default:
		return n, nil
	}
}

// The single upload goroutine announces data only once, immediately
// before its first Write. It never waits for a response between the two.
func (w *openingWriter) Write(p []byte) (int, error) {
	if w.first != nil {
		close(w.first)
		w.first = nil
	}
	return w.PipeWriter.Write(p)
}
