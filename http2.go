package continuity

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// BridgeHTTP2 carries the interactive protocol over one streaming POST
// per dedicated TLS connection. Both must already have negotiated h2.
// The caller retains the same trust and pairing obligations as for Bridge.
func (p Pair) BridgeHTTP2(ctx context.Context, local Endpoint, server bool) error {
	return p.bridge(ctx, local, true, server)
}

type httpStream struct {
	body   io.ReadCloser
	send   func([]byte) error
	finish func()
	closed <-chan struct{}
}

func (s *httpStream) write(c *tls.Conn, timeout time.Duration, data []byte) error {
	// A socket deadline alone cannot interrupt a blocked HTTP/2 flow window.
	timer := time.AfterFunc(timeout, func() { retire(c) })
	defer timer.Stop()
	return s.send(data)
}

func openHTTP(ctx context.Context, c *tls.Conn, server bool) (*httpStream, error) {
	if c.ConnectionState().NegotiatedProtocol != "h2" {
		return nil, errors.New("HTTP/2 ALPN required")
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	if server {
		return acceptHTTP(ctx, c, protocols)
	}
	tr := &http.Transport{Protocols: protocols, DisableCompression: true}
	var used atomic.Bool
	tr.DialTLSContext = func(context.Context, string, string) (net.Conn, error) {
		if !used.CompareAndSwap(false, true) {
			return nil, errors.New("HTTP path already used")
		}
		return c, nil
	}
	in, out := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+c.RemoteAddr().String()+"/", in)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	res, err := tr.RoundTrip(req)
	if err != nil {
		out.Close()
		return nil, err
	}
	if res.ProtoMajor != 2 || res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/octet-stream" {
		out.Close()
		res.Body.Close()
		return nil, errors.New("unexpected HTTP response")
	}
	return &httpStream{body: res.Body, send: func(b []byte) error { _, err := out.Write(b); return err },
		finish: func() { out.Close(); res.Body.Close(); tr.CloseIdleConnections() }}, nil
}

// Serve accepts exactly the preauthenticated TLS connection. Returning
// net.ErrClosed on the second Accept leaves its HTTP session running.
type onceListener struct {
	conn *tls.Conn
	used bool
}

func (l *onceListener) Addr() net.Addr { return l.conn.LocalAddr() }
func (l *onceListener) Close() error   { return nil }
func (l *onceListener) Accept() (net.Conn, error) {
	if l.used {
		return nil, net.ErrClosed
	}
	l.used = true
	return l.conn, nil
}

func acceptHTTP(ctx context.Context, c *tls.Conn, protocols *http.Protocols) (*httpStream, error) {
	ready := make(chan *httpStream)
	release := make(chan struct{})
	ended := make(chan struct{})
	var used atomic.Bool
	srv := &http.Server{Protocols: protocols, MaxHeaderBytes: 8192,
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed {
				close(ended)
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ProtoMajor != 2 || r.Method != http.MethodPost || r.RequestURI != "/" ||
				r.Header.Get("Content-Type") != "application/octet-stream" || !used.CompareAndSwap(false, true) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			flush := http.NewResponseController(w).Flush
			if flush() != nil {
				return
			}
			stream := &httpStream{body: r.Body, send: func(b []byte) error {
				if _, err := w.Write(b); err != nil {
					return err
				}
				return flush()
			}, closed: ended, finish: sync.OnceFunc(func() { close(release) })}
			select {
			case ready <- stream:
				// The handler must outlive every use of the body and response writer.
				<-release
			case <-ctx.Done():
			case <-r.Context().Done():
			}
		})}
	if err := srv.Serve(&onceListener{conn: c}); !errors.Is(err, net.ErrClosed) {
		return nil, err
	}
	select {
	case s := <-ready:
		return s, nil
	case <-ended:
		return nil, errors.New("HTTP connection closed before request")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
