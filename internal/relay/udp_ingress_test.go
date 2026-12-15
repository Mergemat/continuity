package relay

import (
	"encoding/json"
	"net"
	"testing"
	"time"
)

type ingressConn struct {
	net.Conn
	received, overflow, closed uint64
}

func (c ingressConn) UDPIngress() (uint64, uint64, uint64) { return c.received, c.overflow, c.closed }
func (ingressConn) MaxUDPQueueWait() time.Duration         { return 28 * time.Millisecond }
func TestUDPIngressSummary(t *testing.T) {
	s := udpIngressStats{reads: 287}
	s.sample(ingressConn{received: 720, overflow: 420, closed: 2})
	if s.queueWait != 28*time.Millisecond || s.pending != 11 || s.dropped != 420 || s.reads != 287 || s.received != 720 || s.closed != 2 {
		t.Fatal("ingress counters aliased", s)
	}
	s.sample(ingressConn{received: 300, overflow: 14, closed: 3})
	if s.pending != 0 {
		t.Fatal("pending underflow", s)
	}
	for _, d := range []time.Duration{99 * time.Millisecond, 100 * time.Millisecond, 170 * time.Millisecond, 2 * time.Microsecond} {
		s.observe(d)
	}
	if s.slow != 2 || s.maxWait != 170*time.Millisecond {
		t.Fatal("send timing", s)
	}
}

func TestUDPDelayReport(t *testing.T) {
	s := udpStats{started: time.Now(), ingress: udpIngressStats{maxWait: 103 * time.Millisecond, queueWait: 527 * time.Millisecond, slow: 1, dropped: 17, pending: 9}}
	c := &udpClient{h2Used: true}
	if _, present := s.report(c)["maxQUICSmoothedRTTMs"]; present {
		t.Fatal("unobserved RTT reported")
	}
	c.maxQUICSmoothedRTT = 607*time.Millisecond + time.Microsecond
	c.dropped.Add(3)
	b, err := json.Marshal(s.report(c))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]float64{
		"maxQUICSmoothedRTTMs": 607, "maxUDPSendWaitMs": 103, "maxUDPQueueWaitMs": 527, "udpSlowSends": 1, "udpIngressDropped": 17, "udpIngressPending": 9, "localDrops": 3,
	} {
		if got[name] != want {
			t.Errorf("wrong %s: got %v want %v", name, got[name], want)
		}
	}
}

func TestUDPDiagnosticsOptIn(t *testing.T) {
	var n Native
	if n.UDPDiagnosticsEnabled() {
		t.Fatal("UDP measurement enabled without statistics")
	}
	n.config.Stats = true
	if !n.UDPDiagnosticsEnabled() {
		t.Fatal("missing endpoint measurements")
	}
}
