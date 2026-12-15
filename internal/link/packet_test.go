package link

import (
	"net/http"
	"testing"
)

func TestPacketConfirmation(t *testing.T) {
	r := &http.Response{StatusCode: 204, Header: make(http.Header)}
	r.Header.Set("Continuity-Packet", "1")
	if parseGrant(r, false, false) == nil || parseGrant(r, false, true) != nil {
		t.Fatal("legacy negotiation")
	}
	r.Header.Set("Continuity-Ports", "1")
	if parseGrant(r, true, true) != nil {
		t.Fatal("missing grant")
	}
	r.Header.Set("Continuity-TCP-Ports", "22")
	r.Header.Set("Continuity-UDP-Ports", "3478-3481")
	if g := parseGrant(r, true, true); g == nil || !g.TCP.Has(22) || !g.UDP.Has(3480) {
		t.Fatal("grant rejected")
	}
	if g := parseGrant(r, true, false); g == nil || g.TCP.Has(22) || g.UDP.Has(3478) {
		t.Fatal("unsolicited grant")
	}
	if parseGrant(r, false, true) != nil {
		t.Fatal("UDP without opt-in")
	}
	r.Header.Add("Continuity-TCP-Ports", "8080")
	if parseGrant(r, true, true) != nil {
		t.Fatal("ambiguous grant")
	}
	r.Header.Set("Continuity-TCP-Ports", "1-99999")
	if parseGrant(r, true, true) != nil {
		t.Fatal("malformed grant")
	}
}
