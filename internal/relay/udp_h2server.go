package relay

import (
	"context"
	"net/http"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
)

// Each association has its own HTTP/2 request body and response. A record
// must leave the buffered HTTP response promptly even on a quiet flow.
type h2Reply struct {
	w   http.ResponseWriter
	ctl *http.ResponseController
}

func (w h2Reply) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	if err == nil {
		err = w.ctl.Flush()
	}
	return n, err
}
func (w h2Reply) SetWriteDeadline(t time.Time) error { return w.ctl.SetWriteDeadline(t) }

// This is an explicit alternative carrier for ordered records. Only an
// authenticated, authorized full-duplex request can allocate a session.
// The UDP quota, idle timer, replay checks and destination policy are shared
// with the HTTP/3 handler, including on a change of transport.
func (g *Gateway) serveH2UDP(w http.ResponseWriter, r *http.Request, device identity.Pin, policy Policy) {
	if !policy.Web || policy.DialUDP == nil || r.ProtoMajor != 2 || r.URL.RequestURI() != udpPath {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ordered, valid := checkDelivery(r.Header, deliveryH2)
	if !ordered || !valid || r.ContentLength != -1 || len(r.Header.Values(sessionHeader)) != 1 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctl := http.NewResponseController(w)
	// Session idle time replaces the generic HTTP body limit. The flow can
	// legitimately outlive the server's ordinary request read deadline.
	if ctl.SetReadDeadline(time.Time{}) != nil || ctl.SetWriteDeadline(time.Now().Add(3*time.Second)) != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	a := &udpAttachment{stop: cancel}
	u, id, status := g.bindUDP(device, policy, r.Header, a)
	if status != http.StatusOK {
		w.WriteHeader(status)
		return
	}
	keep := true
	defer func() { u.detach(a, keep) }()
	w.Header().Set(sessionHeader, id)
	w.Header().Set(deliveryHeader, deliveryH2)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if ctl.Flush() != nil || ctl.SetWriteDeadline(time.Time{}) != nil {
		return
	}
	a.sender.records = &recordWriter{stream: h2Reply{w, ctl}}
	a.ready.Store(true)
	keep = u.readRecords(ctx, r.Body, a, policy.Extra.UDP, true, func() { r.Body.Close() })
}
