package relay

import (
	"context"
	"net/http"
	"time"

	"github.com/Mergemat/continuity/internal/flowwire"
	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/ports"
)

func (g *gateway) serveFlow(w http.ResponseWriter, r *http.Request, device identity.Pin, p policy) {
	conn, _ := r.Context().Value(connectionKey{}).(*connection)
	udp, extra := r.Header.Get("Continuity-UDP") == "1", r.Header.Get("Continuity-Ports") == "1"
	expected := func(on bool) string {
		if on {
			return "1"
		}
		return ""
	}
	if conn == nil || r.ProtoMajor != 2 || !hybridProtocol(r.TLS, "h2") || !r.TLS.HandshakeComplete ||
		udp && !p.UDP || r.URL.RequestURI() != flowPath ||
		!headerIs(r.Header, flowHeader, flowVersion) || !headerIs(r.Header, "Continuity-UDP", expected(udp)) ||
		!headerIs(r.Header, "Continuity-Ports", expected(extra)) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if !udp {
		p.UDP = false
		p.Extra.UDP = ports.Set{}
	}
	if !extra {
		p.Extra = ports.Grant{}
	} else if p.Extra.TCP.String() == "" && p.Extra.UDP.String() == "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.Method == http.MethodHead {
		if udp && g.datagrams != nil && g.datagrams.downloads && headerIs(r.Header, sessionHeader, "1") {
			g.datagrams.grant(conn, r, w)
		}
		h := w.Header()
		padHeaders(h, conn.cover)
		h.Set(flowHeader, flowVersion)
		if udp {
			h.Set("Continuity-UDP", "1")
		}
		if extra {
			h.Set("Continuity-Ports", "1")
		}
		if t := p.Extra.TCP.String(); t != "" {
			h.Set("Continuity-TCP-Ports", t)
		}
		if u := p.Extra.UDP.String(); u != "" {
			h.Set("Continuity-UDP-Ports", u)
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctl := http.NewResponseController(w)
	if ctl.SetReadDeadline(time.Now().Add(5*time.Second)) != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	var header [256]byte
	b, err := flowwire.Read(r.Body, header[:], 20)
	if err != nil || ctl.SetReadDeadline(time.Time{}) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	dst, packet, err := flowwire.Destination(b)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	dial, release := g.admit(device, p, dst, packet)
	if dial == nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	defer release()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(g.ctx, cancel)
	defer stop()
	setup, done := context.WithTimeout(ctx, 8*time.Second)
	local, err := dial(setup)
	done()
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer local.Close()
	var download *downloadSender
	if packet && g.datagrams != nil && g.datagrams.packets && headerIs(r.Header, datagramHeader, "1") {
		var unregister func()
		local, unregister = g.datagrams.register(ctx, w, r, local)
		defer unregister()
	} else if !packet && udp && r.Header.Get(streamHeader) != "" {
		if session := conn.downloads.Load(); session != nil {
			var releaseStream func()
			download, releaseStream = session.add(w, r)
			defer releaseStream()
		}
	}
	padHeaders(w.Header(), conn.cover)
	w.Header().Set(flowHeader, flowVersion)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if ctl.Flush() != nil {
		return
	}
	serveStream(ctx, local, r.Body, w, ctl, packet, conn, download)
}

func headerIs(h http.Header, key, value string) bool {
	v := h.Values(key)
	if value == "" {
		return len(v) == 0
	}
	return len(v) == 1 && v[0] == value
}
