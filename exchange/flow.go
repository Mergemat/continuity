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

const (
	previewHeader  = "Exchange-Preview"
	previewVersion = "offset/1"
	offsetHeader   = "Exchange-Offset"
	previewSample  = 2 * paceWindow
	maxOffset      = 12 * pageSize
)

type previewCredit struct {
	path  int
	after uint64 // last local delivery before a winning preview took over
}

// Protected by Session.mu. Data copied into a response buffer can safely
// outlive an ACK, including a late write on a disconnected path.
type flowBuffer struct {
	probeUntil             time.Time
	sender                 *byte // Identity only. Never retain a QUIC connection.
	pages                  [][]byte
	bulk, draining, burst  bool
	served                 bool
	lastCredit             time.Time
	previousGap, creditLag time.Duration
	base, end              uint64
	// The gateway refreshes its lease when a request arrives. Only count
	// progress on another request, never writes to the current response.
	lastProgress time.Time
	adopted      uint64 // cumulative credit explicitly sent by the winning HTTP/2 preview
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
	preview := r.ProtoMajor == 2 && !starting && r.Method == "GET" && exact(r.Header, previewHeader, "1")
	var shift uint64
	if len(r.Header.Values(offsetHeader)) != 0 {
		raw := r.Header.Get(offsetHeader)
		n, err := strconv.ParseUint(raw, 10, 32)
		if !preview || err != nil || n == 0 || n > maxOffset || n%pageSize != 0 ||
			!exact(r.Header, offsetHeader, strconv.FormatUint(n, 10)) {
			s.mu.Unlock()
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// A preview can only use buffered data. Never wait for future
		// bytes or release the intervening unacknowledged prefix.
		if n+previewSample > f.end-pos {
			s.mu.Unlock()
			w.WriteHeader(http.StatusConflict)
			return
		}
		shift = n
	}
	var path *replayPath
	if r.ProtoMajor == 3 {
		path, _ = r.Context().Value(replayPathKey{}).(*replayPath)
	}
	if !preview && (r.Method == http.MethodGet || starting) {
		previous := f.sender
		f.sender = nil
		if path != nil {
			f.sender = path.token
		}
		if previous != f.sender && !f.probeUntil.IsZero() {
			f.probeUntil = time.Time{}
			if f.loans() > 1 {
				f.draining = true
				s.shrinkReplay()
			}
		}
	}
	if pos > f.base {
		now := time.Now()
		if r.Method == "POST" {
			s.replayCredit(pos, now, path)
			if r.ProtoMajor == 2 && !starting && exact(r.Header, previewHeader, "adopt") {
				f.adopted = pos
			}
		}
		f.base = pos
		s.shrinkReplay()
		f.lastProgress = now
		s.signal()
	}
	// A reconnecting peer may need proof of the new cursor before its
	// next upload. When no bytes are ready, confirm immediately instead
	// of waiting for the upload or a heartbeat. Keep ordinary first
	// requests and data-bearing responses coalesced.
	flush := starting || r.Method == http.MethodGet && f.served && pos == f.end && !s.outEOF && !preview
	if starting || r.Method == http.MethodGet {
		f.served = true
	}
	s.mu.Unlock()
	if r.Method == "POST" && !starting {
		w.WriteHeader(204)
		return
	}
	if shift != 0 {
		w.Header().Set(offsetHeader, strconv.FormatUint(shift, 10))
		pos += shift
	}
	start := pos
	var limit uint64
	if preview {
		// HTTP/2 can enqueue the replay window before losing a speed trial.
		// Leave a page in flight beyond one ordinary cumulative credit.
		limit = start + ackStep + pageSize
	}
	w.Header().Set(flowHeader, flowVersion)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(200)
	ctl := http.NewResponseController(w)
	if flush && ctl.Flush() != nil {
		return
	}
	buf := make([]byte, 4+pageSize)
	var nextWrite time.Time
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
		if limit != 0 && f.adopted > start {
			limit = 0
		}
		dst := buf[4:]
		if limit != 0 {
			dst = dst[:min(uint64(pageSize), limit-pos)]
		}
		n := 0
		var interval time.Duration
		hold := false
		if !f.probeUntil.IsZero() && path != nil && f.sender == path.token {
			interval = s.replayInterval(path)
			// A link can slow down before QUIC sees the first delayed ACK.
			// Allow one additional 384 KiB credit step until a fresh receipt
			// spans that RTT. Always leave the ordinary MiB available so the
			// client can return credit, even while sharing or draining.
			if pos-f.base >= flowCredit {
				probing := pos-f.base >= flowCredit+expandedCredit/4 && f.lastCredit.Before(f.probeUntil)
				hold = probing || f.draining || time.Now().Before(s.replay.bulk(s.peer, 0).interactiveUntil)
			}
		}
		if !hold {
			n = f.readAt(dst, pos)
		}
		eof, change := s.outEOF && pos == f.end, s.changed
		if n == 0 && pos == f.end && (eof || f.bulk && time.Since(f.lastCredit) >= 2*time.Second) {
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
			if interval > 0 {
				if wait := time.Until(nextWrite); wait > 0 {
					idle.Reset(wait)
					select {
					case <-s.ctx.Done():
						return
					case <-r.Context().Done():
						return
					case <-idle.C:
					}
				}
				nextWrite = time.Now().Add(interval * time.Duration(n) / pageSize)
			}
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
			case <-idle.C:
				// Reuse the heartbeat deadline. A missing confirmation falls
				// back to an ordinary cursor GET, never a fabricated EOF.
				if limit != 0 && pos == limit {
					code = rotateFrame
				}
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
