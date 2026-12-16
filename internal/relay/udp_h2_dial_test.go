package relay

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http/httptrace"
	"syscall"
	"testing"
)

func TestUDPH2UnusedAttempt(t *testing.T) {
	ctx, unused := watchUDPH2Dial(t.Context())
	tr := httptrace.ContextClientTrace(ctx)
	tr.ConnectDone("tcp", "", nil)
	tr.TLSHandshakeDone(tls.ConnectionState{}, x509.UnknownAuthorityError{})
	if unused() {
		t.Fatal("untrusted certificate treated as a missing dial")
	}
	ctx, unused = watchUDPH2Dial(t.Context())
	tr = httptrace.ContextClientTrace(ctx)
	tr.TLSHandshakeDone(tls.ConnectionState{}, io.EOF)
	if !unused() {
		t.Fatal("lost TLS handshake charged as POST")
	}
	tr.GotConn(httptrace.GotConnInfo{Reused: true})
	tr.ConnectDone("tcp", "", syscall.ECONNREFUSED)
	if unused() {
		t.Fatal("connection assignment must win over any failed dial")
	}
}
