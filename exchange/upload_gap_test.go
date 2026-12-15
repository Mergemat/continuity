package exchange

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"testing"
	"testing/synctest"
	"time"
)

// Block inside Read after this very stream earns a full-size buffer.
// The final read returns the whole old buffer and EOF together.
type gapUpload struct {
	*memory
	resume  chan struct{}
	warm    int
	blocked bool
}

func (g *gapUpload) Read(p []byte) (int, error) {
	if len(p) == chunk {
		g.blocked = true
		<-g.resume
		n, _ := g.memory.Read(p)
		return n, io.EOF
	}
	n, err := g.memory.Read(p)
	g.warm += n
	return n, err
}

func TestUploadReadGap(t *testing.T) {
	for _, kibit := range []int{64, 128} {
		t.Run(fmt.Sprintf("%dKibit", kibit), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { simulateUploadReadGap(t, kibit) })
		})
	}
}

func simulateUploadReadGap(t *testing.T, kibit int) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	dst := &memory{src: bytes.NewReader(nil)}
	s := NewSession(ctx, dst)
	defer s.Close()
	queue := make(chan *bufferedPUT, window)
	c := uploadEOFClient(t, bufferedUploadPath(s, queue))
	c.History = new(PathHistory)
	// In a full replay window a receipt may arrive just after releasing
	// its queue credit. Leave room for all the 32 and 96 KiB reads
	// before the first 128 KiB read, regardless of scheduling order.
	data := make([]byte, (window+1)*chunk)
	for i := range data {
		data[i] = byte(i/1024 + i/(256<<10))
	}
	src := &gapUpload{memory: &memory{src: bytes.NewReader(data)}, resume: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- c.upload(ctx, src, cancel, 0) }()

	// Give every outstanding PUT a fast receipt until the source blocks.
	for {
		synctest.Wait()
		if len(queue) == 0 {
			break
		}
		time.Sleep(time.Millisecond)
		for range len(queue) {
			close((<-queue).ready)
		}
	}
	q := &c.History.uploads
	q.mu.Lock()
	trained := q.used == 0 && q.limit > initialUpload
	q.mu.Unlock()
	if !src.blocked || src.src.Len() < chunk || !trained {
		close(src.resume)
		t.Fatalf("failed to train an idle stream: blocked=%t remaining=%d trained=%t", src.blocked, src.src.Len(), trained)
	}
	time.Sleep(time.Second)
	start := time.Now()
	close(src.resume)
	// Both transports now share a single slower uplink. A tick serializes
	// at most 1 KiB including partial transmissions lost to retries.
	var active []*bufferedPUT
	var peak, sent int
	for {
		synctest.Wait()
		if len(done) != 0 {
			break
		}
		for len(queue) > 0 {
			active = append(active, <-queue)
		}
		if len(active) == 0 || time.Since(start) > time.Minute {
			t.Fatal("no upload progress")
		}
		share := 1024 / len(active)
		buffered := 0
		for _, p := range active {
			buffered += p.size
			n := min(share, p.left)
			p.left -= n
			sent += n
		}
		peak = max(peak, buffered)
		time.Sleep(8 * time.Second / time.Duration(kibit))
		synctest.Wait()
		pending := active[:0]
		for _, p := range active {
			if p.ctx.Err() != nil {
				continue
			}
			if p.left == 0 {
				close(p.ready)
			} else {
				pending = append(pending, p)
			}
		}
		active = pending
	}
	err := <-done
	_, retries := c.Counts()
	s.mu.Lock()
	defer s.mu.Unlock()
	t.Logf("gap read=%d peak=%d sent=%d delivered=%d retries=%d elapsed=%v", chunk, peak, sent, dst.dst.Len()-src.warm, retries, time.Since(start))
	if err != nil || !s.inEOF || !bytes.Equal(dst.dst.Bytes(), data[:src.warm+chunk]) || sent != chunk || peak > initialUpload || retries != 0 {
		t.Fatal("stale read exceeded reset allowance or failed delivery", err)
	}
}
