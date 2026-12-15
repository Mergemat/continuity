package exchange

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"
)

func TestLateStandby(t *testing.T) {
	c := NewDualClient([2]Path{}, [2]Path{}, time.Second)
	c.Stall = 50 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	c.ready[1].Store(true)
	watch := c.watch(1, true, cancel)
	defer watch.pause()
	c.ready[3].Store(true)
	<-ctx.Done()
	if ctx.Err() != context.Canceled || c.Stalls() != 1 {
		t.Fatal("late standby did not shorten stalled read")
	}
}

func TestDualRetryBound(t *testing.T) {
	var visited []int
	var pairs [4]Path
	for i := range pairs {
		pairs[i] = Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			visited = append(visited, i)
			return nil, io.ErrUnexpectedEOF
		})}
	}
	c := NewDualClient([2]Path(pairs[:2]), [2]Path(pairs[2:]), time.Second)
	for i := range c.ready {
		c.ready[i].Store(true)
	}
	_, _, err := c.do(t.Context(), "GET", "/0", nil)
	if err == nil || len(visited) != 4 || visited[0] != 0 || visited[1] != 2 {
		t.Fatal(err, visited)
	}
	seen := map[int]bool{}
	for _, i := range visited {
		if seen[i] {
			t.Fatal("repeated stale path", visited)
		}
		seen[i] = true
	}
	c.DropAddress()
	visited = nil
	_, _, err = c.do(t.Context(), "GET", "/0", nil)
	if err == nil || len(visited) != 2 || visited[0] < 2 || visited[1] < 2 {
		t.Fatal(err, visited)
	}
}
