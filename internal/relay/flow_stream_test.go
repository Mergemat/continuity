package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"testing/synctest"

	"github.com/Mergemat/continuity/internal/flowwire"
)

// Emulate a split first write and a burst of datagrams while the gateway
// is still dialing. Use the actual padded wire length to check the cap.
func TestPendingWindow(t *testing.T) {
	for _, udp := range []bool{false, true} {
		t.Run(map[bool]string{false: "TCP", true: "UDP"}[udp], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				parts := [][]byte{bytes.Repeat([]byte{1}, 1200), bytes.Repeat([]byte{2}, 1200), bytes.Repeat([]byte{3}, flowwire.MaxPacket), bytes.Repeat([]byte{4}, 550)}
				var reads []io.Reader
				for _, b := range parts {
					reads = append(reads, bytes.NewReader(b))
				}
				var wire bytes.Buffer
				ready := make(chan struct{})
				defer func() {
					if ready != nil {
						close(ready)
					}
				}()
				done := make(chan error, 1)
				go func(admitted <-chan struct{}) {
					done <- sendFlow(t.Context(), io.MultiReader(reads...), &wire, flowwire.NewCover(), udp, nil, admitted)
				}(ready)
				synctest.Wait()
				before := wire.Len()
				if before < 2400+2*flowwire.Header || before > pendingWindow {
					t.Fatalf("sent %d bytes before admission", before)
				}
				if !udp && before != pendingWindow {
					t.Fatalf("stopped TCP at %d", before)
				}
				close(ready)
				ready = nil
				err := <-done
				if udp && err != io.EOF || !udp && err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, flowwire.MaxWire)
				var got []byte
				records := 0
				for wire.Len() != 0 {
					data, err := flowwire.Read(&wire, buf, flowwire.MaxPayload)
					if err != nil {
						t.Fatal(err)
					}
					if udp && (records >= len(parts) || !bytes.Equal(data, parts[records])) {
						t.Fatal("UDP packet changed")
					}
					got = append(got, data...)
					records++
				}
				if !bytes.Equal(got, bytes.Join(parts, nil)) {
					t.Fatal("payload changed")
				}
			})
		})
	}
}

func TestCancelPendingWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var wire bytes.Buffer
		done := make(chan error, 1)
		go func() {
			done <- sendFlow(ctx, bytes.NewReader(make([]byte, 2*pendingWindow)), &wire, flowwire.NewCover(), false, nil, make(chan struct{}))
		}()
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) || wire.Len() != pendingWindow {
			t.Fatalf("sent %d bytes, err=%v", wire.Len(), err)
		}
	})
}
