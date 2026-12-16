package relay

import (
	"testing"
	"time"
)

func TestRoamUDPRecoveryBudget(t *testing.T) {
	f := newRoamFixture(t, 2)
	cfg := f.controller.currentNative().config
	var budget udpResumeBudget
	now := time.Unix(1, 0)
	first := f.controller.currentNative().udp
	for i := range 6 {
		if !budget.allow(first, cfg, now) {
			t.Fatalf("ordinary recovery %d rejected", i+1)
		}
	}
	if budget.allow(first, cfg, now) {
		t.Fatal("seventh ordinary recovery accepted")
	}
	for i := range 8 {
		old := f.controller.currentNative().udp
		next := f.prepare(int32(3 - i%2))
		if budget.allow(old, cfg, now) {
			t.Fatal("unpublished candidate bypassed recovery bound")
		}
		f.commit(next)
		f.check("after managed publication")
		wrong := cfg
		wrong.Identity += "bad"
		if budget.allow(old, wrong, now) {
			t.Fatal("changed identity bypassed ordinary retry budget")
		}
		if !budget.allow(old, cfg, now) {
			t.Fatal("published replacement refused")
		}
		if budget.allow(next.udp, cfg, now) {
			t.Fatal("publication reset ordinary retry budget")
		}
	}
	if !budget.allow(f.controller.currentNative().udp, cfg, now.Add(time.Minute+time.Nanosecond)) {
		t.Fatal("ordinary retry allowance did not expire")
	}
}
