package relay

import (
	"io"
	"testing"
)

func TestDeliveryCounters(t *testing.T) {
	c, peer := tcpPair(t)
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	before, ok := readDelivery(raw)
	if !ok {
		t.Fatal("missing socket counters")
	}
	var data [8192]byte
	if _, err := peer.Write(data[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, data[:]); err != nil {
		t.Fatal(err)
	}
	after, ok := readDelivery(raw)
	if !ok || after.received-before.received != uint64(len(data)) {
		t.Fatal("unexpected receive counter", before.received, after.received)
	}
	sample := observeDelivery(c)
	if sample == nil || !sample().valid {
		t.Fatal("unexpected impairment")
	}
	c.Close()
	if _, ok := readDelivery(raw); ok || sample().valid {
		t.Fatal("used closed socket")
	}
}
