package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"continuity.local/continuity/internal/relay"
)

// Only the disposable fixture may inject this fault. Keep the gateway's
// datagram capability and both real HTTPS transports.
type partialGateway struct{ *relay.Gateway }

func (g partialGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/flow/0") {
		w = &partialWriter{ResponseWriter: w, ctx: r.Context(), proto: r.ProtoMajor, interval: 250 * time.Millisecond}
	}
	g.Gateway.ServeHTTP(w, r)
}

type partialWriter struct {
	http.ResponseWriter
	ctx      context.Context
	proto    int
	interval time.Duration
	sent     int
	injected bool
}

func (w *partialWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Exchange writes a complete frame per call. Drip 36 bytes of one
// sufficiently large frame, then let a client without recovery finish.
// Resumed GETs start at a positive cursor and are never slowed again.
func (w *partialWriter) Write(b []byte) (int, error) {
	if len(b) < 4 || int(binary.BigEndian.Uint32(b)) != len(b)-4 {
		return w.ResponseWriter.Write(b)
	}
	if w.injected || w.sent < 256<<10 || len(b) < 128 {
		n, err := w.ResponseWriter.Write(b)
		if err == nil {
			w.sent += n - 4
		}
		return n, err
	}
	w.injected = true
	fmt.Fprintf(os.Stderr, "partial-frame h%d\n", w.proto)
	ctl := http.NewResponseController(w.ResponseWriter)
	for i := range 36 {
		n, err := w.ResponseWriter.Write(b[i : i+1])
		if err != nil {
			return i + n, err
		}
		if n != 1 {
			return i, io.ErrShortWrite
		}
		if err = ctl.Flush(); err != nil {
			return i + 1, err
		}
		select {
		case <-w.ctx.Done():
			return i + 1, w.ctx.Err()
		case <-time.After(w.interval):
		}
	}
	n, err := w.ResponseWriter.Write(b[36:])
	return n + 36, err
}
