package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

func TestH2PipeDuplex(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Method != http.MethodPost || r.URL.Path != udpPath || r.Header.Get(deliveryHeader) != deliveryVersion {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set(deliveryHeader, deliveryVersion)
		w.(http.Flusher).Flush()
		// Echo the probe and the entire data frame, then consume release.
		for _, size := range []int64{1, maxPacket + 3} {
			if _, err := io.CopyN(w, r.Body, size); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
		var release [1]byte
		if _, err := io.ReadFull(r.Body, release[:]); err != nil || release[0] != recordRelease {
			t.Error("missing release", err)
		}
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	req, _ := http.NewRequest(http.MethodPost, s.URL+udpPath, nil)
	req.Header.Set(deliveryHeader, deliveryVersion)
	attach, detach := context.WithCancel(ctx)
	p, res, err := openH2Pipe(attach, ctx, s.Client().Transport, req)
	detach()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if res.Header.Get(deliveryHeader) != deliveryVersion || req.Body != nil {
		t.Fatal("incorrect response metadata or request mutated")
	}
	writer := recordWriter{stream: p}
	var buf [maxPacket]byte
	if err := writer.control(recordProbe, time.Second); err != nil {
		t.Fatal(err)
	}
	if kind, _, err := readRecord(p, buf[:]); err != nil || kind != recordProbe {
		t.Fatal("probe", kind, err)
	}
	packet := bytes.Repeat([]byte{73}, maxPacket)
	clear(packet[:3])
	if err := writer.send(packet); err != nil {
		t.Fatal(err)
	}
	if kind, b, err := readRecord(p, buf[:]); err != nil || kind != recordData || !bytes.Equal(packet, b) {
		t.Fatal("data", kind, len(b), err)
	}
	if err := writer.control(recordRelease, time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Read(buf[:]); err != io.EOF {
		t.Fatal("release", err)
	}
}

func TestH2PipeOpening(t *testing.T) {
	for _, reject := range []bool{true, false} {
		attach, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if reject {
				w.Header().Set("Refusal", "busy")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			cancel()
			<-r.Context().Done()
		}))
		s.EnableHTTP2 = true
		s.StartTLS()
		req, _ := http.NewRequest(http.MethodPost, s.URL+udpPath, nil)
		p, res, err := openH2Pipe(attach, t.Context(), s.Client().Transport, req)
		cancel()
		if p != nil {
			p.Close()
			t.Error("unexpected successful attachment")
		}
		s.Close()
		if reject {
			if !errors.Is(err, ErrDenied) || res == nil || res.StatusCode != http.StatusForbidden || res.Header.Get("Refusal") != "busy" {
				t.Fatal("rejection", err)
			}
		} else if !errors.Is(err, context.Canceled) {
			t.Fatal("attach cancellation", err)
		}
	}
}

type h2PipeTransport func(*http.Request) (*http.Response, error)

func (f h2PipeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestH2PipeOpeningDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, "https://example.invalid"+udpPath, nil)
		attach, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		tr := h2PipeTransport(func(r *http.Request) (*http.Response, error) {
			defer r.Body.Close()
			// The transport cannot return until the request reader unblocks.
			io.Copy(io.Discard, r.Body)
			return nil, r.Context().Err()
		})
		if p, _, err := openH2Pipe(attach, t.Context(), tr, req); p != nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("opening deadline", err)
		}
	})
}

func TestH2PipeRequiresHTTP2(t *testing.T) {
	req, _ := http.NewRequest(http.MethodPost, "https://example.invalid"+udpPath, nil)
	calls := 0
	tr := h2PipeTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		r.Body.Close()
		return &http.Response{ProtoMajor: 1, StatusCode: 200, Body: http.NoBody}, nil
	})
	if p, _, err := openH2Pipe(t.Context(), t.Context(), tr, req); p != nil || !errors.Is(err, ErrDenied) || calls != 1 {
		t.Fatal("unexpected fallback", err, calls)
	}
}

func TestH2PipeBlocked(t *testing.T) {
	for _, mode := range []string{"close", "cancel", "race"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				req, _ := http.NewRequest(http.MethodPost, "https://example.invalid"+udpPath, nil)
				r, w := net.Pipe()
				defer w.Close()
				var body io.ReadCloser
				tr := h2PipeTransport(func(req *http.Request) (*http.Response, error) {
					body = req.Body
					return &http.Response{ProtoMajor: 2, StatusCode: 200, Body: r}, nil
				})
				p, _, err := openH2Pipe(t.Context(), ctx, tr, req)
				if err != nil {
					t.Fatal(err)
				}
				defer body.Close()
				start := time.Now()
				p.SetWriteDeadline(start.Add(time.Second))
				if _, err := p.Write([]byte{1}); !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) != time.Second {
					t.Fatal("deadline", err)
				}
				p.SetWriteDeadline(time.Now().Add(time.Second))
				p.SetWriteDeadline(time.Time{})
				errs := make(chan error, 2)
				go func() { _, err := p.Write([]byte{1}); errs <- err }()
				go func() { _, err := p.Read(make([]byte, 1)); errs <- err }()
				time.Sleep(2 * time.Second)
				if len(errs) != 0 {
					t.Fatal("unexpected completion after deadline reset")
				}
				switch mode {
				case "cancel":
					cancel()
				case "close":
					p.Close()
				case "race":
					go cancel()
					go p.Close()
					go p.Close()
				}
				for range 2 {
					if <-errs == nil {
						t.Fatal("blocked operation succeeded")
					}
				}
				if err := p.Close(); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

// Retiring a managed pool can coincide with response delivery. A known
// rejection stays final. A successful but retired pipe still needs to
// resume elsewhere because it cannot carry records.
func TestH2PipeRetireResponse(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusOK} {
		lifetime, retire := context.WithCancel(t.Context())
		req, _ := http.NewRequest(http.MethodPost, "https://example.invalid"+udpPath, nil)
		tr := h2PipeTransport(func(r *http.Request) (*http.Response, error) {
			defer r.Body.Close()
			retire()
			return &http.Response{ProtoMajor: 2, StatusCode: status, Body: http.NoBody}, nil
		})
		p, res, err := openH2Pipe(t.Context(), lifetime, tr, req)
		retire()
		want := context.Canceled
		if status == http.StatusForbidden {
			want = ErrDenied
		}
		if p != nil || res == nil || res.StatusCode != status || !errors.Is(err, want) {
			t.Errorf("response %d returned %v, want %v", status, err, want)
		}
	}
}
