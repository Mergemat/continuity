package relay

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/Mergemat/continuity/internal/flowwire"
)

func writeFlow(w io.Writer, cover *flowwire.Cover, b []byte, n int) error {
	data, err := flowwire.Seal(b, n, min(len(b), cover.Size(n+flowwire.Header)))
	if err != nil {
		return err
	}
	sent, err := w.Write(data)
	if err == nil && sent != len(data) {
		return io.ErrShortWrite
	}
	return err
}

func sendFlow(ctx context.Context, src io.Reader, dst io.Writer, cover *flowwire.Cover, udp bool, ctl *http.ResponseController, ready <-chan struct{}) error {
	size := flowwire.MaxWire
	if udp {
		size = flowwire.Header + flowwire.MaxPacket + 1
	}
	b := make([]byte, size)
	for {
		// Limit early data until the gateway has admitted this stream. Even
		// a full wave of concurrent opens must fit inside the connection window.
		payload := b[flowwire.Header:]
		if ready != nil && !udp {
			payload = payload[:flowwire.MaxPacket]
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
			if e := writeFlow(dst, cover, b, n); e != nil {
				return e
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
		if n > 0 && ready != nil {
			select {
			case <-ready:
				ready = nil
			case <-ctx.Done():
				return ctx.Err()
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
func serveStream(ctx context.Context, local io.ReadWriteCloser, body io.ReadCloser, w http.ResponseWriter, ctl *http.ResponseController, udp bool, cover *flowwire.Cover) {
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
	err := sendFlow(ctx, local, w, cover, udp, ctl, nil)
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
