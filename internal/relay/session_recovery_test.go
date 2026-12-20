package relay

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
)

func TestSessionReceipts(t *testing.T) {
	valid := receipt{strings.Repeat("a1", 24), 3, 0}
	if empty, ok := parseReceipt(http.Header{}); !ok || empty != (receipt{}) {
		t.Fatal("new request should have no receipt")
	}
	h := make(http.Header)
	valid.set(h)
	if got, ok := parseReceipt(h); !ok || got != valid {
		t.Fatal("receipt round-trip failed")
	}
	for _, name := range []string{handleHeader, attemptHeader, receiptHeader} {
		for _, v := range []string{"", "-1", " 1", "01", "18446744073709551616"} {
			invalid := h.Clone()
			invalid.Set(name, v)
			if _, ok := parseReceipt(invalid); ok {
				t.Fatal("accepted invalid receipt field", name)
			}
		}
		invalid := h.Clone()
		invalid.Add(name, h.Get(name))
		if _, ok := parseReceipt(invalid); ok {
			t.Fatal("accepted duplicate field", name)
		}
		invalid = h.Clone()
		invalid.Del(name)
		if _, ok := parseReceipt(invalid); ok {
			t.Fatal("accepted missing field", name)
		}
	}
}

func TestSessionLease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		device := identity.Pin{1}
		policy := Policy{Limit: 128}
		g := NewGateway(t.Context(), map[identity.Pin]Policy{device: policy})
		defer g.Close()
		g.resize(24)
		l, h := g.reserveSession(device, policy, true, false, receipt{})
		if l == nil {
			t.Fatal("missing reservation")
		}
		req := receipt{h, 1, 0}
		ctx, b, release := l.bind(t.Context(), req)
		if b == nil {
			t.Fatal("no initial binding")
		}
		for _, tc := range []struct {
			id            identity.Pin
			udp, extended bool
		}{
			{identity.Pin{2}, true, false}, {device, false, false}, {device, true, true},
		} {
			if other, _ := g.reserveSession(tc.id, policy, tc.udp, tc.extended, req); other != nil {
				t.Fatal("resumed with a different device or policy")
			}
		}
		if _, dup, _ := l.bind(t.Context(), req); dup != nil || ctx.Err() != nil {
			t.Fatal("duplicate generation interrupted active request")
		}
		b.Release()
		release()
		time.Sleep(time.Second)
		req.generation++
		same, _ := g.reserveSession(device, policy, true, false, req)
		if same != l {
			t.Fatal("lost a lease before the first complete record")
		}
		_, b, release = l.bind(t.Context(), req)
		if b == nil {
			t.Fatal("failed to resume")
		}
		time.Sleep(recoveryGrace + time.Second)
		if l.s.Closing() {
			t.Fatal("previous timer canceled replacement")
		}
		b.Release()
		release()
		time.Sleep(recoveryGrace + time.Second)
		synctest.Wait()
		if _, ok := g.sessions[key{device, h}]; ok || g.carriers[device] != 0 {
			t.Fatal("detached lease leaked")
		}
		if next, _ := g.reserveSession(device, policy, true, false, req); next != nil {
			t.Fatal("expired lease returned a new session")
		}
	})
}

func TestSessionRepeatedChecks(t *testing.T) {
	device := identity.Pin{4}
	p := Policy{Limit: 128}
	g := NewGateway(t.Context(), map[identity.Pin]Policy{device: p})
	defer g.Close()
	g.resize(24)
	for range 12 {
		l, h := g.reserveSession(device, p, false, false, receipt{})
		if l == nil {
			t.Fatal("isolated check exhausted idle slots")
		}
		_, b, release := l.bind(context.Background(), receipt{h, 1, 0})
		if b == nil {
			t.Fatal("missing new binding")
		}
		b.Release()
		release()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.sessions) != 1 || g.carriers[device] != len(g.sessions) || !g.fits(0, 65, 0) {
		t.Fatal("incorrect lease accounting")
	}
}

func TestSessionSmallGateway(t *testing.T) {
	lab := sessionFixture(t, nil, nil)
	// 24 full-size Exchange slots. One carrier and 65 small destinations
	// must fit. Per-device policy remains an independent hard cap.
	lab.gateway.resize(24)
	n := lab.client(t)
	sessionCheck(t, n)
	g := lab.gateway
	p := g.policies[lab.device]
	admit := g.admission(lab.device, p)
	for i := range 65 {
		dial, release := admit(testTarget, i%4 == 0)
		if dial == nil {
			t.Fatalf("only %d destinations admitted", i)
		}
		defer release()
	}
	g.resize(8)
	if dial, _ := admit(testTarget, false); dial != nil {
		t.Fatal("new flow admitted under pressure")
	}
	g.resize(24)
	if dial, release := admit(testTarget, false); dial == nil {
		t.Fatal("did not recover after memory pressure")
	} else {
		release()
	}
}
