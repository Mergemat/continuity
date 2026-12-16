package relay

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// The transport pulls records from a synchronous pipe. Its write deadlines
// cover request-body backpressure without starting a goroutine per record.
type h2Pipe struct {
	out    net.Conn
	in     io.ReadCloser
	cancel context.CancelFunc
	once   sync.Once
	err    error
}

// The caller supplies a pinned HTTP/2 transport and a bodyless POST. The
// response is for metadata only. Its body belongs to the pipe on success
// and has already been closed on rejection.
func openH2Pipe(attach, lifetime context.Context, transport http.RoundTripper, req *http.Request) (*h2Pipe, *http.Response, error) {
	if transport == nil || req == nil || req.Method != http.MethodPost || req.URL == nil || req.URL.Scheme != "https" || req.URL.RequestURI() != udpPath || req.Body != nil {
		return nil, nil, ErrDenied
	}
	if err := attach.Err(); err != nil {
		return nil, nil, err
	}
	if err := lifetime.Err(); err != nil {
		return nil, nil, err
	}

	ctx, cancel := context.WithCancel(lifetime)
	body, out := net.Pipe()
	r := req.Clone(ctx)
	r.Body, r.GetBody, r.ContentLength = body, nil, -1
	stopAttach := context.AfterFunc(attach, cancel)
	// A transport may already be blocked reading the request body when
	// the opening deadline expires, before there is a response to close.
	unblock := context.AfterFunc(ctx, func() { out.Close() })
	res, err := transport.RoundTrip(r)
	stopAttach()
	unblock()
	// A known rejection must not become a retryable transport error
	// when the controller retires this pool at the same instant.
	if err == nil && (res == nil || res.ProtoMajor != 2 || res.StatusCode != http.StatusOK || res.Body == nil) {
		err = ErrDenied
	} else if cause := attach.Err(); cause != nil {
		err = cause
	} else if cause := ctx.Err(); cause != nil {
		err = cause
	}
	if err != nil {
		cancel()
		out.Close()
		if res != nil && res.Body != nil {
			res.Body.Close()
		}
		return nil, res, err
	}
	p := &h2Pipe{out: out, in: res.Body, cancel: cancel}
	context.AfterFunc(ctx, func() { p.Close() })
	return p, res, nil
}

func (p *h2Pipe) Read(b []byte) (int, error)         { return p.in.Read(b) }
func (p *h2Pipe) Write(b []byte) (int, error)        { return p.out.Write(b) }
func (p *h2Pipe) SetWriteDeadline(t time.Time) error { return p.out.SetWriteDeadline(t) }
func (p *h2Pipe) Close() error {
	p.once.Do(func() {
		p.cancel()
		p.out.SetWriteDeadline(time.Time{})
		p.out.Close()
		p.err = p.in.Close()
	})
	return p.err
}
