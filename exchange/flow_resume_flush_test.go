package exchange

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"
)

type firstFlowFlush struct {
	*httptest.ResponseRecorder
	flushed bool
}

func (w *firstFlowFlush) FlushError() error { w.flushed = true; return io.ErrClosedPipe }
func TestQuietResumeFlush(t *testing.T) {
	for _, name := range []string{"new", "repeat", "zero", "queued", "finished", "preview", "start", "denied"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pos := uint64(9)
				if name == "new" || name == "zero" || name == "start" {
					pos = 0
				}
				f := &flowBuffer{base: pos, end: pos, served: name != "new" && name != "start", pages: make([][]byte, 1)}
				if name == "queued" {
					f.append([]byte("payload"))
				}
				s := &Session{ctx: t.Context(), changed: make(chan struct{}), flow: f, outEOF: name == "finished"}
				if name == "denied" {
					pos++
				}
				req := httptest.NewRequest("GET", "/", nil)
				req.ProtoMajor = 2
				if name == "start" {
					req.Method = "POST"
				}
				if name == "preview" {
					req.Header.Set(previewHeader, "1")
				}
				w := &firstFlowFlush{ResponseRecorder: httptest.NewRecorder()}
				before := time.Now()
				s.serveFlow(w, req, fmt.Sprintf("flow/%d", pos), name == "start")
				early := w.flushed && time.Since(before) == 0 && w.Body.Len() == 0
				if early != (name == "repeat" || name == "zero" || name == "start") || !f.served || name == "denied" && w.Code != http.StatusConflict {
					t.Fatalf("early=%v status=%d bytes=%d", early, w.Code, w.Body.Len())
				}
			})
		})
	}
}
