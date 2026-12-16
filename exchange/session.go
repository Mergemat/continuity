// Package exchange transfers a single ordered byte stream in both directions
// using independently retryable HTTPS resources. No routes are installed.
package exchange

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	chunk  = 128 << 10
	window = 8
)

type Endpoint interface {
	io.ReadWriteCloser
	CloseWrite() error
}

type part struct {
	data   []byte
	digest [32]byte
}

// Session serves one authenticated peer and one stream, across any number
// of dedicated HTTP connections. Require mutual TLS with a pinned peer.
type Session struct {
	selected                 chan struct{}
	flow                     *flowBuffer
	replay                   *ReplayBudget
	ctx                      context.Context
	cancel                   context.CancelFunc
	ep                       Endpoint
	mu                       sync.Mutex
	changed                  chan struct{}
	id                       string
	peer                     [32]byte
	in, out                  map[uint64]*part
	next, produced, released uint64
	inEOF, outEOF            bool
	err                      error
	done                     chan struct{}
	finish                   sync.Once
	workers                  sync.WaitGroup
}

func NewSession(parent context.Context, ep Endpoint) *Session {
	return NewSessionWithReplay(parent, ep, nil)
}

// NewSessionWithReplay shares an optional replay budget across a gateway.
// A nil budget keeps the one MiB window used by NewSession.
func NewSessionWithReplay(parent context.Context, ep Endpoint, pool *ReplayBudget) *Session {
	ctx, cancel := context.WithCancel(parent)
	s := &Session{replay: pool, selected: make(chan struct{}), ctx: ctx, cancel: cancel, ep: ep, changed: make(chan struct{}), in: make(map[uint64]*part), out: make(map[uint64]*part), done: make(chan struct{})}
	s.workers.Go(s.deliver)
	s.workers.Go(s.produce)
	s.workers.Go(func() { <-ctx.Done(); ep.Close() })
	return s
}

func (s *Session) Close() {
	s.cancel()
	s.workers.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.flow == nil {
		return
	}
	s.releaseBulk()
	if f := s.flow; len(f.pages) > flowCredit/pageSize {
		// A canceled HTTP handler can outlive the producer. Invalidate the
		// retained range under the same lock used by readAt before release.
		f.base = f.end
		returned := f.loans()
		f.pages = nil
		s.replay.used.Add(-returned)
	}
}

func (s *Session) Wait() error {
	select {
	case <-s.done:
		return nil
	case <-s.ctx.Done():
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.err != nil {
			return s.err
		}
		return s.ctx.Err()
	}
}
func (s *Session) signal() { close(s.changed); s.changed = make(chan struct{}) }
func (s *Session) fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err == nil {
		s.err = err
	}
	s.cancel()
}

func writePart(ep Endpoint, b []byte) error {
	if len(b) == 0 {
		return ep.CloseWrite()
	}
	n, err := ep.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

// Only this worker writes locally. A lost HTTP response cannot cause
// another request to deliver the same part twice.
func (s *Session) deliver() {
	for s.ctx.Err() == nil {
		s.mu.Lock()
		p, change := s.in[s.next], s.changed
		s.mu.Unlock()
		if p == nil {
			select {
			case <-change:
				continue
			case <-s.ctx.Done():
				return
			}
		}
		if err := writePart(s.ep, p.data); err != nil {
			s.fail(err)
			return
		}
		s.mu.Lock()
		eof := len(p.data) == 0
		p.data = nil
		s.next++
		if s.next > window {
			delete(s.in, s.next-window-1)
		}
		s.inEOF = eof
		s.signal()
		s.mu.Unlock()
		if eof {
			return
		}
	}
}

func (s *Session) produce() {
	select {
	case <-s.ctx.Done():
		return
	case <-s.selected:
	}
	if s.flow != nil {
		s.produceFlow()
		return
	}
	var buf []byte
	for s.ctx.Err() == nil {
		s.mu.Lock()
		full, change := s.produced-s.released >= window, s.changed
		s.mu.Unlock()
		if full {
			select {
			case <-change:
				continue
			case <-s.ctx.Done():
				return
			}
		}
		if buf == nil {
			buf = make([]byte, chunk)
		}
		n, err := s.ep.Read(buf)
		if err != nil && err != io.EOF {
			s.fail(err)
			return
		}
		if n == 0 && err == nil {
			continue
		}
		s.mu.Lock()
		if n > 0 {
			// Keep a scratch buffer for small reads instead of pinning a full
			// 128 KiB for each short reply in the replay window.
			data := buf[:n]
			if n < chunk/2 {
				data = bytes.Clone(data)
			} else {
				buf = nil
			}
			s.out[s.produced] = &part{data: data}
			s.produced++
		}
		s.outEOF = err == io.EOF
		s.signal()
		s.mu.Unlock()
		if err == io.EOF {
			return
		}
	}
}

func readUpload(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, error) {
	// HTTP/2 already has a request read timeout. Only bound the finite
	// HTTP/3 upload, since a successful POST can stream its reply for hours.
	if r.ProtoMajor == 3 {
		rc := http.NewResponseController(w)
		if rc.SetReadDeadline(time.Now().Add(45*time.Second)) == nil {
			defer rc.SetReadDeadline(time.Time{})
		}
	}
	return io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
}

func (s *Session) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || (r.ProtoMajor != 2 && r.ProtoMajor != 3) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	id, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if len(id) != 32 {
		w.WriteHeader(400)
		return
	}
	if _, err := hex.DecodeString(id); err != nil {
		w.WriteHeader(400)
		return
	}
	fingerprint := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
	s.mu.Lock()
	if s.id == "" && (r.Method == "HEAD" || IsStart(r)) && key == "" {
		s.id = id
		s.peer = fingerprint
		if s.replay != nil {
			s.replay.opening(s.peer)
		}
		if r.Header.Get(flowHeader) == flowVersion {
			s.flow = &flowBuffer{pages: make([][]byte, flowCredit/pageSize)}
		}
		close(s.selected)
	}
	match := s.id == id && s.peer == fingerprint
	complete := s.inEOF && s.outEOF
	s.mu.Unlock()
	if !match {
		w.WriteHeader(403)
		return
	}
	if key == "" {
		switch r.Method {
		case "HEAD":
			if s.flow != nil {
				w.Header().Set(flowHeader, flowVersion)
				w.Header().Set(startHeader, startVersion)
				if r.ProtoMajor == 2 {
					w.Header().Set(previewHeader, previewVersion)
				}
			}
			w.WriteHeader(200)
		case "POST":
			if !IsStart(r) || s.flow == nil {
				w.WriteHeader(400)
				return
			}
			b, err := readUpload(w, r, MaxPrefix)
			if err != nil || int64(len(b)) != r.ContentLength {
				w.WriteHeader(400)
				return
			}
			if status := s.put(r.Context(), 0, b, time.Time{}); status != 204 {
				w.WriteHeader(status)
				return
			}
			w.Header().Set(startHeader, startVersion)
			s.serveFlow(w, r, "flow/0", true)
		case "DELETE":
			if !complete {
				w.WriteHeader(409)
				return
			}
			w.WriteHeader(204)
			s.finish.Do(func() { close(s.done) })
		default:
			w.WriteHeader(405)
		}
		return
	}
	if strings.HasPrefix(key, "flow/") {
		s.serveFlow(w, r, key, false)
		return
	}
	if s.flow != nil && r.Method == "GET" {
		w.WriteHeader(409)
		return
	}
	seq, err := strconv.ParseUint(key, 10, 63)
	if err != nil {
		w.WriteHeader(400)
		return
	}
	switch r.Method {
	case "PUT":
		arrived := time.Now()
		data, err := readUpload(w, r, chunk)
		if err != nil || len(data) > chunk {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(s.put(r.Context(), seq, data, arrived))
	case "GET":
		data, status := s.get(r.Context(), seq)
		if status == 200 {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		}
		w.WriteHeader(status)
		if status == 200 {
			w.Write(data)
		}
	default:
		w.WriteHeader(405)
	}
}

func (s *Session) put(ctx context.Context, n uint64, data []byte, arrived time.Time) int {
	digest := sha256.Sum256(data)
	for {
		s.mu.Lock()
		p := s.in[n]
		switch {
		case p != nil && p.digest != digest:
			s.mu.Unlock()
			return 409
		case n < s.next:
			s.mu.Unlock()
			if p == nil {
				return 410
			}
			return 204
		case s.inEOF || n >= s.next+window:
			s.mu.Unlock()
			return 409
		case p == nil:
			s.in[n] = &part{data, digest}
			if s.flow != nil && arrived.After(s.flow.lastProgress) {
				s.flow.lastProgress = arrived
			}
			s.signal()
		}
		change := s.changed
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return 408
		case <-s.ctx.Done():
			return 503
		case <-change:
		}
	}
}

func (s *Session) get(ctx context.Context, n uint64) ([]byte, int) {
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		s.mu.Lock()
		if n < s.released || n >= s.produced+window {
			s.mu.Unlock()
			return nil, 409
		}
		// The peer issues request n only after delivering n-window locally.
		for s.released+window <= n {
			delete(s.out, s.released)
			s.released++
			s.signal()
		}
		p, eof, change := s.out[n], s.outEOF, s.changed
		s.mu.Unlock()
		if p != nil {
			return p.data, 200
		}
		if eof {
			return nil, 204
		}
		select {
		case <-ctx.Done():
			return nil, 408
		case <-s.ctx.Done():
			return nil, 503
		case <-change:
		case <-timer.C:
			return nil, 202
		}
	}
}

var errRejected = errors.New("exchange request rejected")
