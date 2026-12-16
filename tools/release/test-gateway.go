//go:build ignore

// The hosted Linux smoke test checks both transports independently, without
// opening an Exchange session or contacting an upstream destination.
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

func main() {
	if len(os.Args) != 5 || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		log.Fatal("only for test-gateway.sh on a GitHub-hosted runner")
	}
	dir, address, port := os.Args[1], os.Args[2], os.Args[4]
	if port != "18443" && port != "18444" {
		log.Fatal("expected a gateway test port")
	}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		log.Fatal(err)
	}
	addrs, err := lo.Addrs()
	if err != nil {
		log.Fatal(err)
	}
	for _, addr := range addrs {
		if address == "192.0.2.241" && addr.String() == address+"/32" ||
			address == "2001:db8::241" && addr.String() == address+"/128" {
			check(dir, address, port, os.Args[3] == "true")
			return
		}
	}
	if address == "2001:db8::241" {
		log.Fatal("expected the test IPv6 alias on lo")
	}
	log.Fatal("expected the test IPv4 alias on lo")
}

func check(dir, address, port string, allPorts bool) {
	tlsConfig, _, err := identity.Load(filepath.Join(dir, "device"), []string{filepath.Join(dir, "gateway.pem")}, false)
	if err != nil {
		log.Fatal(err)
	}
	tlsConfig.ServerName = address
	h2 := &http2.Transport{TLSClientConfig: tlsConfig.Clone()}
	defer h2.CloseIdleConnections()
	h3 := &http3.Transport{TLSClientConfig: tlsConfig.Clone()}
	defer h3.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var extra string
	if allPorts {
		extra = "1-52,54-65535"
	}
	for _, test := range []struct {
		rt       http.RoundTripper
		proto    int
		delivery string
	}{{h2, 2, link.UDPDeliveryH2}, {h3, 3, link.UDPDeliveryStream}} {
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+net.JoinHostPort(address, port)+"/packet", nil)
		if err != nil {
			log.Fatal(err)
		}
		req.Header.Set("Continuity-UDP", "1")
		req.Header.Set("Continuity-Ports", "1")
		req.Header.Set(link.UDPDeliveryHeader, test.delivery)
		resp, err := test.rt.RoundTrip(req)
		if err != nil {
			log.Fatalf("HTTP/%d pairing check: %v", test.proto, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent || resp.ProtoMajor != test.proto ||
			resp.Header.Get("Continuity-Ports") != "1" || resp.Header.Get("Continuity-TCP-Ports") != extra ||
			resp.Header.Get("Continuity-UDP-Ports") != extra ||
			resp.Header.Get("Continuity-Packet") != "1" || resp.Header.Get(link.UDPDeliveryHeader) != test.delivery {
			log.Fatalf("unexpected HTTP/%d packet grant (status %d)", test.proto, resp.StatusCode)
		}
		fmt.Printf("HTTP/%d packet grant verified with pinned mutual TLS\n", test.proto)
	}
}
