package main

import "testing"

func TestFlowLimit(t *testing.T) {
	for _, test := range []struct{ configured, standalone, managed int }{
		{-1, 0, 0}, {1, 1, 1}, {12, 12, 12}, {64, 64, 64}, {65, 65, 65}, {1024, 1024, 1024}, {1025, 0, 0},
	} {
		for _, managed := range []bool{false, true} {
			want := test.standalone
			if managed {
				want = test.managed
			}
			got, err := flowLimit(test.configured, managed)
			if (err != nil) != (want == 0) || got != want {
				t.Fatalf("configured %d, managed=%v: got %d (%v), want %d", test.configured, managed, got, err, want)
			}
		}
	}
}

func TestAutomaticFlowLimit(t *testing.T) {
	auto, err := flowLimit(0, true)
	if err != nil || auto < 1 || auto > 1024 {
		t.Fatal(auto, err)
	}
	if standalone, err := flowLimit(0, false); err != nil || standalone != 12 {
		t.Fatal("changed standalone default")
	}
}
