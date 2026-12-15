package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestGatewayUDPStatsWindows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var s GatewayUDPStats
		var out bytes.Buffer
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		start := time.Now()
		go s.WriteToLog(ctx, &out, time.Second)
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		if out.Len() != 0 {
			t.Fatal("logged an idle interval")
		}

		private := errors.New("device secret at 192.0.2.1")
		s.Forward(nil)
		s.Forward(private)
		s.received(udpReadSample{age: 10 * time.Second, dropped: 100})
		s.received(udpReadSample{age: -time.Second, known: true, tracked: true})
		for _, d := range []time.Duration{0, 100*time.Millisecond - 1, 100 * time.Millisecond, time.Second - 1, time.Second} {
			s.received(udpReadSample{age: d, known: true, tracked: true, dropped: 2})
		}
		s.Submitted(99*time.Millisecond, nil)
		s.Submitted(100*time.Millisecond, nil)
		s.Submitted(time.Second, private)
		s.Submitted(1250*time.Millisecond, nil)
		s.Handover()
		time.Sleep(time.Second)
		synctest.Wait()
		if bytes.Count(out.Bytes(), []byte{'\n'}) != 1 {
			t.Fatal("expected one complete window before shutdown")
		}
		s.Handover()
		time.Sleep(125 * time.Millisecond)
		cancel()
		synctest.Wait()

		// Check the exact public keys and values. No extra strings or nested
		// data, including the supplied errors, may enter the output.
		want := map[string]any{
			"gatewayUDP": true, "timestamp": start.Add(2 * time.Second).UTC().Format(time.RFC3339Nano), "intervalMs": 1000.0,
			"forwards": 2.0, "forwardErrors": 1.0, "received": 7.0, "agedSamples": 5.0,
			"dropTrackedReads": 6.0, "socketDrops": 10.0,
			"maxQueueAgeMs": 1000.0, "queueAgeAtLeast100Ms": 3.0, "queueAgeAtLeast1s": 1.0,
			"submissions": 4.0, "submitErrors": 1.0, "maxSubmitWaitMs": 1250.0,
			"submitWaitAtLeast100Ms": 3.0, "submitWaitAtLeast1s": 2.0, "handovers": 1.0,
		}
		dec := json.NewDecoder(&out)
		var got map[string]any
		if err := dec.Decode(&got); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("unexpected UDP window %v, want %v", got, want)
		}
		var final gatewayUDPWindow
		if err := dec.Decode(&final); err != nil {
			t.Fatal(err)
		}
		if final != (gatewayUDPWindow{GatewayUDP: true, Timestamp: time.Now().UTC(), IntervalMs: 125, Handovers: 1}) {
			t.Fatalf("windows overlapped or final flush failed: %+v", final)
		}
		if err := dec.Decode(&final); err != io.EOF {
			t.Fatal("unexpected additional log data", err)
		}
	})
}

type gatewayUDPBlockedLog struct {
	buf     bytes.Buffer
	release chan struct{}
}

func (w *gatewayUDPBlockedLog) Write(p []byte) (int, error) {
	if w.release != nil {
		<-w.release
		w.release = nil
		return 0, io.ErrClosedPipe
	}
	return w.buf.Write(p)
}

func TestGatewayUDPStatsBlockedWriter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var s GatewayUDPStats
		release := make(chan struct{})
		out := &gatewayUDPBlockedLog{release: release}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		s.Forward(nil)
		go s.WriteToLog(ctx, out, time.Second)
		time.Sleep(time.Second)
		synctest.Wait()

		// The first write blocks for more than a complete interval and
		// fails. All producers must finish before the writer is released.
		var workers sync.WaitGroup
		for range 8 {
			workers.Go(func() {
				for range 1000 {
					s.Forward(io.EOF)
					s.received(udpReadSample{age: time.Second, known: true})
					s.Submitted(time.Millisecond, nil)
					s.Handover()
				}
			})
		}
		workers.Wait()
		time.Sleep(1500 * time.Millisecond)
		close(release)
		synctest.Wait()
		cancel()
		synctest.Wait()
		var got gatewayUDPWindow
		if err := json.Unmarshal(out.buf.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.IntervalMs != 1500 || got.Forwards != 8000 || got.ForwardErrors != 8000 ||
			got.Received != 8000 || got.AgedSamples != 8000 || got.QueueAgeAtLeast1s != 8000 ||
			got.Submissions != 8000 || got.Handovers != 8000 {
			t.Fatalf("incorrect window after delayed write: %+v", got)
		}
	})
}

func TestGatewayUDPStatsDisabled(t *testing.T) {
	var s *GatewayUDPStats
	s.Forward(io.EOF)
	s.received(udpReadSample{age: time.Second, known: true})
	s.Submitted(time.Second, io.EOF)
	s.Handover()
	s.WriteToLog(t.Context(), io.Discard, time.Second)
	s = &GatewayUDPStats{}
	s.WriteToLog(t.Context(), nil, time.Second)
	s.WriteToLog(t.Context(), io.Discard, 0)
}
