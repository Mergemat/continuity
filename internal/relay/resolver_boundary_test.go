package relay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/Mergemat/continuity/internal/ports"
	"golang.org/x/net/dns/dnsmessage"
)

func TestPacketDNSReservedWithAllPorts(t *testing.T) {
	const all = "1-52,54-65535"
	grant, err := ports.Parse(all, all)
	if err != nil {
		t.Fatal(err)
	}
	n := &Native{config: ClientConfig{UDP: true}, extended: true, linkDNS: true}
	n.grant.Store(&grant)
	if n.Allow(linkDNS4, true) || n.Allow(linkDNS4, false) {
		t.Fatal("link-local DNS enabled without a configured resolver")
	}
	if err := n.setupDNS(t.Context(), "1.1.1.1"); err != nil {
		t.Fatal(err)
	}
	defer n.dns.close()
	for _, udp := range []bool{false, true} {
		for _, dst := range []netip.AddrPort{dns4, dns6, netip.MustParseAddrPort("169.254.10.1:53")} {
			if !n.Allow(dst, udp) {
				t.Fatalf("unavailable virtual resolver %s (udp=%t)", dst, udp)
			}
		}
		for _, target := range []string{
			"1.1.1.1:53", "[2606:4700:4700::1111]:53", "192.168.1.1:53",
			"[::ffff:169.254.10.1]:53", "169.254.10.2:53", "169.254.10.1:443",
		} {
			if n.Allow(netip.MustParseAddrPort(target), udp) {
				t.Fatalf("permitted %s (udp=%t)", target, udp)
			}
		}
	}
}

func TestPacketDNSOutageReturnsServerFailure(t *testing.T) {
	for _, ip := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		t.Run(ip, func(t *testing.T) {
			n := new(Native)
			if err := n.setupDNS(t.Context(), ip); err != nil {
				t.Fatal(err)
			}
			defer n.dns.close()
			tr := n.dns.transport
			if tr.Proxy != nil || tr.DialContext == nil || tr.DialTLSContext != nil {
				t.Fatal("resolver must use its own tunnel dialer without a system proxy")
			}
			if _, err := tr.DialContext(t.Context(), "tcp", "other.test:443"); !errors.Is(err, ErrDenied) {
				t.Fatalf("resolver allowed an alternate destination: %v", err)
			}
			// Simulate a disconnected gateway entirely in memory.
			var attempts atomic.Int32
			tr.DialContext = func(_ context.Context, _, addr string) (net.Conn, error) {
				attempts.Add(1)
				if addr != net.JoinHostPort(ip, "443") {
					t.Errorf("unexpected DNS destination %q", addr)
				}
				return nil, ErrDenied
			}
			q := dnsmessage.Question{Name: dnsmessage.MustNewName("fixture.test."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}
			msg := dnsmessage.Message{Header: dnsmessage.Header{ID: 17, RecursionDesired: true}, Questions: []dnsmessage.Question{q}}
			raw, err := msg.Pack()
			if err != nil {
				t.Fatal(err)
			}
			for _, udp := range []bool{false, true} {
				var answer dnsmessage.Message
				if err := answer.Unpack(n.dns.answer(t.Context(), raw, udp)); err != nil {
					t.Fatal(err)
				}
				if !answer.Response || answer.RCode != dnsmessage.RCodeServerFailure || answer.ID != msg.ID ||
					len(answer.Questions) != 1 || answer.Questions[0] != q || len(answer.Answers) != 0 || answer.Truncated {
					t.Fatalf("unexpected response to a failed DoH query (udp=%t): %+v", udp, answer)
				}
			}
			if got := attempts.Load(); got != 2 {
				t.Fatalf("got %d DoH attempts for two failed queries", got)
			}
		})
	}
}
