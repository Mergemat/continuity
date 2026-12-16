package exchange

import (
	"encoding/binary"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// A cumulative byte cursor replaces per-part polling on negotiated downloads.
// Each ordinary cursor retains at most one MiB. A gateway can opt in to
// a bounded pool for long downloads. Allocate pages only as needed.
const (
	flowHeader  = "Exchange-Download"
	flowVersion = "cursor-1"
	pageSize    = 32 << 10
	flowCredit  = 1 << 20
	ackStep     = flowCredit / 4
	endFrame    = ^uint32(0)
	rotateFrame = endFrame - 1
)

// Protected by Session.mu. Data copied into a response buffer can safely
// outlive an ACK, including a late write on a disconnected path.
type flowBuffer struct {
	pages                  [][]byte
	bulk, draining, burst  bool
	lastCredit             time.Time
	previousGap, creditLag time.Duration
	base, end              uint64
	// The gateway refreshes its lease when a request arrives. Only count
	// progress on another request, never writes to the current response.
	lastProgress time.Time
}

func (f *flowBuffer) append(data []byte) {
	for len(data) > 0 {
		i, j := (f.end/pageSize)%uint64(len(f.pages)), f.end%pageSize
		if f.pages[i] == nil {
			f.pages[i] = make([]byte, pageSize)
		}
		n := copy(f.pages[i][j:], data)
		f.end += uint64(n)
		data = data[n:]
	}
}
func (f *flowBuffer) readAt(dst []byte, pos uint64) int {
	total := 0
	for len(dst) > 0 && pos < f.end {
		i, j := (pos/pageSize)%uint64(len(f.pages)), pos%pageSize
		n := copy(dst[:min(uint64(len(dst)), f.end-pos)], f.pages[i][j:])
		total += n
		dst = dst[n:]
		pos += uint64(n)
	}
	return total
}

func (s *Session) produceFlow() {
	buf := make([]byte, pageSize)
	for s.ctx.Err() == nil {
		s.mu.Lock()
		room := uint64(len(s.flow.pages)*pageSize) - (s.flow.end - s.flow.base)
		if s.flow.draining {
			room = 0
		}
		change := s.changed
		s.mu.Unlock()
		if room == 0 {
			select {
			case <-s.ctx.Done():
				return
			case <-change:
				continue
			}
		}
		n, err := s.ep.Read(buf[:min(uint64(len(buf)), room)])
		if err != nil && err != io.EOF {
			s.fail(err)
			return
		}
		if n == 0 && err == nil {
			s.fail(io.ErrNoProgress)
			return
		}
		s.mu.Lock()
		s.flow.append(buf[:n])
		s.outEOF = err == io.EOF
		s.signal()
		s.mu.Unlock()
		if err == io.EOF {
			return
		}
	}
}

func (s *Session) serveFlow(w http.ResponseWriter, r *http.Request, key string, starting bool) {
	// A fresh GET also acknowledges the delivered prefix. An old POST can
	// arrive afterwards, so cumulative acknowledgements never move backwards.
	raw, _ := strings.CutPrefix(key, "flow/")
	pos, err := strconv.ParseUint(raw, 10, 63)
	if err != nil || (r.Method != "GET" && r.Method != "POST") {
		w.WriteHeader(400)
		return
	}
	s.mu.Lock()
	f := s.flow
	if f == nil || pos > f.end || (r.Method == "GET" && pos < f.base) {
		s.mu.Unlock()
		w.WriteHeader(409)
		return
	}
	if pos > f.base {
		now := time.Now()
		if r.Method == "POST" {
			s.replayCredit(pos, now)
		}
		f.base = pos
		s.shrinkReplay()
		f.lastProgress = now
		s.signal()
	}
	s.mu.Unlock()
	if r.Method == "POST" && !starting {
		w.WriteHeader(204)
		return
	}
	w.Header().Set(flowHeader, flowVersion)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(200)
	ctl := http.NewResponseController(w)
	if starting && ctl.Flush() != nil {
		return
	}
	buf := make([]byte, 4+pageSize)
	opened := time.Now()
	idle := time.NewTimer(2 * time.Second)
	defer idle.Stop()
	for r.Context().Err() == nil && s.ctx.Err() == nil {
		s.mu.Lock()
		if pos < f.base {
			s.mu.Unlock()
			return
		}
		renewed := opened
		if f.lastProgress.After(renewed) {
			renewed = f.lastProgress
		}
		n := f.readAt(buf[4:], pos)
		eof, change := s.outEOF, s.changed
		if n == 0 && (eof || f.bulk && time.Since(f.lastCredit) >= 2*time.Second) {
			s.releaseBulk()
			s.shrinkReplay()
		}
		s.mu.Unlock()
		code := uint32(n)
		switch {
		case time.Since(renewed) >= 30*time.Second:
			code = rotateFrame
			n = 0
		case n > 0:
			pos += uint64(n)
		case eof:
			code = endFrame
		default:
			select {
			case <-change:
				continue
			case <-s.ctx.Done():
				return
			case <-r.Context().Done():
				return
			case <-idle.C: // heartbeat while the upstream is quiet
			}
		}
		binary.BigEndian.PutUint32(buf, code)
		if _, err := w.Write(buf[:4+n]); err != nil {
			return
		}
		if code == endFrame || code == rotateFrame {
			return
		}
		if err := ctl.Flush(); err != nil {
			return
		}
		idle.Reset(2 * time.Second)
	}
}
