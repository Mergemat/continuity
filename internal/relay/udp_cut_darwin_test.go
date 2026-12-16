package relay

import (
	"bytes"
	"fmt"
	"testing"
	"time"
)

// Lose both ordered transports before the OS publishes a new interface.
// Closing the association pool leaves the controller and local flow live.
func TestUDPManagedEarlyCut(t *testing.T) {
	for _, proto := range []int32{2, 3} {
		t.Run(fmt.Sprintf("H%d", proto), func(t *testing.T) {
			f := newRoamFixture(t, proto)
			r := f.controller
			old := r.currentNative()
			before := time.Now()
			old.udp.close()
			// Neither preparing nor aborting the first candidate publishes it.
			f.prepare(5 - proto)
			r.Abort()
			n := f.prepare(5 - proto)
			// One packet presented during the gap cannot be replayed later.
			f.appUDP.SetWriteDeadline(time.Now().Add(time.Second))
			if _, err := f.appUDP.Write([]byte("gap")); err != nil {
				t.Fatal(err)
			}
			select {
			case <-old.retired:
				t.Fatal("prepare retired the active route")
			case <-f.udpDone:
				t.Fatal("UDP flow ended before publication")
			case <-time.After(500 * time.Millisecond):
			}
			if f.lab.epoch() != 0 || r.currentNative() != old || f.lab.session() != f.session {
				t.Fatal("unpublished route used")
			}
			// Preserve the two original attempt numbers even when a failed
			// handshake never sent its CONNECT. Resume with a fresh epoch.
			f.commitEpoch(n, 3)
			f.appUDP.SetDeadline(time.Now().Add(time.Second))
			f.udp.SetDeadline(time.Now().Add(time.Second))
			msg := []byte("reply first")
			var b [64]byte
			if _, err := f.udp.WriteToUDPAddrPort(msg, f.peer); err != nil {
				t.Fatal(err)
			}
			if n, err := f.appUDP.Read(b[:]); err != nil || !bytes.Equal(b[:n], msg) {
				t.Fatal("reply lost", err)
			}
			if _, err := f.appUDP.Write(msg); err != nil {
				t.Fatal(err)
			}
			nread, peer, err := f.udp.ReadFromUDPAddrPort(b[:])
			if err != nil || !bytes.Equal(b[:nread], msg) || peer != f.peer || f.lab.session() != f.session || f.lab.calls.Load() != 1 {
				t.Fatal("lost, replayed or rebound", err)
			}
			t.Logf("single peer resumed after %v epoch %d", time.Since(before), f.lab.epoch())
		})
	}
}
