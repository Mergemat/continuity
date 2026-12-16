package exchange

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type uploadRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *uploadRecorder) SetReadDeadline(d time.Time) error {
	w.deadlines = append(w.deadlines, d)
	return nil
}

func TestUploadReadDeadline(t *testing.T) {
	for _, proto := range []int{2, 3} {
		w := &uploadRecorder{ResponseRecorder: httptest.NewRecorder()}
		r := httptest.NewRequest("POST", "https://localhost/", strings.NewReader("abcde"))
		r.ProtoMajor = proto
		start := time.Now()
		data, err := readUpload(w, r, 3)
		if err != nil || string(data) != "abcd" {
			t.Fatal("expected the overflow byte", err)
		}
		if proto == 2 {
			if len(w.deadlines) != 0 {
				t.Fatal("overrode server read timeout")
			}
			continue
		}
		if len(w.deadlines) != 2 || w.deadlines[0].Before(start.Add(45*time.Second)) || w.deadlines[0].After(time.Now().Add(45*time.Second)) || !w.deadlines[1].IsZero() {
			t.Fatalf("expected a bounded read then an unrestricted response, got %v", w.deadlines)
		}
	}
}
