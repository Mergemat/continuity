package relay

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/Mergemat/continuity/internal/flowwire"
)

// Keep the entire pending wave under the connection window, including
// OPENs and padding. The number of local reads is not a protocol boundary.
const pendingWindow = 4 << 10

func sealFlow(cover *flowwire.Cover, b []byte, n int) ([]byte, error) {
	return flowwire.Seal(b, n, min(len(b), cover.Size(n+flowwire.Header)))
}

func writeFlow(w io.Writer, cover *flowwire.Cover, b []byte, n int) (int, error) {
	data, err := sealFlow(cover, b, n)
	if err != nil {
		return 0, err
	}
	sent, err := w.Write(data)
	if err == nil && sent != len(data) {
		return sent, io.ErrShortWrite
	}
	return sent, err
}

func sendFlow(ctx context.Context, src io.Reader, dst io.Writer, cover *flowwire.Cover, udp bool, ctl *http.ResponseController, ready <-chan struct{}) error {
	size := flowwire.MaxWire
	if udp {
		size = flowwire.Header + flowwire.MaxPacket + 1
	}
	b := make([]byte, size)
	remaining := pendingWindow
	for {
		if ready != nil {
			select {
			case <-ready:
				ready = nil
			default:
			}
		}
		payload := b[flowwire.Header:]
		if ready != nil && !udp && remaining > flowwire.Header {
			payload = payload[:remaining-flowwire.Header]
		}
		n, err := src.Read(payload)
		if n > 0 {
			if udp && n > flowwire.MaxPacket {
				return flowwire.ErrRecord
			}
			if ctl != nil {
				if e := ctl.SetWriteDeadline(time.Now().Add(15 * time.Second)); e != nil {
					return e
				}
			}
			// Hold one local read when the window is full. Always read UDP
			// whole, even if the next datagram may not fit yet.
			if ready != nil && n+flowwire.Header > remaining {
				select {
				case <-ready:
					ready = nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			record := b
			if ready != nil {
				record = b[:min(remaining, len(b))]
			}
			sent, e := writeFlow(dst, cover, record, n)
			if e != nil {
				return e
			}
			if ready != nil {
				remaining -= sent
			}
			if ctl != nil {
				if e := ctl.Flush(); e != nil {
					return e
				}
				if e := ctl.SetWriteDeadline(time.Time{}); e != nil {
					return e
				}
			}
		}
		if err == io.EOF && !udp {
			return nil
		}
		if err != nil {
			return err
		}
		if n == 0 && !udp {
			return io.ErrNoProgress
		}
	}
}

func receiveFlow(r io.Reader, local io.Writer, udp, down bool) error {
	limit := flowwire.MaxPayload
	if udp {
		limit = flowwire.MaxPacket
	}
	b := make([]byte, flowwire.MaxWire)
	for {
		data, err := flowwire.Read(r, b, limit)
		if !udp && (down && err == flowwire.ErrFIN || !down && err == io.EOF) {
			if cw, ok := local.(interface{ CloseWrite() error }); ok {
				return cw.CloseWrite()
			}
			return io.ErrClosedPipe
		}
		if err != nil {
			return err
		}
		n, e := local.Write(data)
		if e != nil {
			return e
		}
		if n != len(data) {
			return io.ErrShortWrite
		}
	}
}

// Do not let a response FIN close the independent upload. The handler owns
// the ResponseWriter until both directions have finished or have been reset.
func serveStream(ctx context.Context, local io.ReadWriteCloser, body io.ReadCloser, w http.ResponseWriter, ctl *http.ResponseController, udp bool, conn *connection) {
	stop := context.AfterFunc(ctx, func() { local.Close() })
	defer stop()
	uploaded := make(chan error, 1)
	go func() {
		err := receiveFlow(body, local, udp, false)
		if err != nil {
			local.Close()
		}
		uploaded <- err
	}()
	var download io.Reader = local
	if !udp && conn.queue != nil {
		download = &bulkReader{src: local, ctx: ctx, queue: conn.queue, remaining: initialBurst}
	}
	err := sendFlow(ctx, download, w, conn.cover, udp, ctl, nil)
	if err == nil {
		ctl.SetWriteDeadline(time.Now().Add(15 * time.Second))
		err = flowwire.WriteFIN(w)
		if err == nil {
			err = ctl.Flush()
		}
		ctl.SetWriteDeadline(time.Time{})
	}
	if err != nil {
		body.Close()
		local.Close()
	}
	if e := <-uploaded; e != nil || err != nil {
		panic(http.ErrAbortHandler)
	}
}
