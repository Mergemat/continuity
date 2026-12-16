package link

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mergemat/continuity/exchange"
)

func TestReplacementDial(t *testing.T) {
	for _, mode := range []string{"route ready", "still down", "canceled", "short", "no deadline", "TLS", "response lost", "denied", "success", "GET", "other URL", "body"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				limit := 3 * time.Second
				if mode == "short" {
					limit = settleRoute
				}
				if mode != "no deadline" {
					scoped, stop := context.WithTimeout(ctx, limit)
					defer stop()
					ctx = scoped
				}
				r, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://192.0.2.1:443/packet", nil)
				if err != nil {
					t.Fatal(err)
				}
				switch mode {
				case "GET":
					r.Method = "GET"
				case "other URL":
					r.URL.Path = "/other"
				case "body":
					r.Body = http.NoBody
				case "canceled":
					time.AfterFunc(150*time.Millisecond, cancel)
				}
				r.Header.Set("Continuity-UDP", "1")
				start := time.Now()
				count := 0
				tr := replacementGrant{packetTransport(func(got *http.Request) (*http.Response, error) {
					count++
					if got.Header.Get("Continuity-UDP") != "1" || got.Method != r.Method || got.URL.String() != r.URL.String() || got.Host != r.Host {
						t.Fatal("changed check")
					}
					switch mode {
					case "TLS":
						return nil, x509.UnknownAuthorityError{}
					case "response lost":
						return nil, io.ErrUnexpectedEOF
					case "denied":
						return &http.Response{StatusCode: 403, Body: http.NoBody}, nil
					}
					if mode == "success" || count == 2 && mode == "route ready" {
						return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
					}
					return nil, &net.OpError{Net: "tcp", Op: "dial", Err: syscall.ECONNREFUSED}
				})}
				resp, err := tr.RoundTrip(r)
				want, delay := 1, time.Duration(0)
				if mode == "route ready" || mode == "still down" {
					want, delay = 2, settleRoute
				}
				if mode == "canceled" {
					delay = 150 * time.Millisecond
					if !errors.Is(err, context.Canceled) {
						t.Fatal(err)
					}
				}
				if count != want || time.Since(start) != delay {
					t.Fatalf("%d dials in %v", count, time.Since(start))
				}
				if mode == "success" || mode == "route ready" || mode == "denied" {
					status := 204
					if mode == "denied" {
						status = 403
					}
					if err != nil || resp == nil || resp.StatusCode != status {
						t.Fatal("response lost", err)
					}
				} else if err == nil {
					t.Fatal("unexpected success")
				}
			})
		})
	}
}

func TestReplacementRequiresChosenAddress(t *testing.T) {
	for _, denied := range []bool{true, false} {
		var other atomic.Int32
		const chosen = "[2001:db8::1]:443"
		tr := packetTransport(func(r *http.Request) (*http.Response, error) {
			h := make(http.Header)
			h.Set("Continuity-Packet", "1")
			h.Set(UDPDeliveryHeader, UDPDeliveryH2)
			res := &http.Response{ProtoMajor: 2, StatusCode: 204, Header: h, Body: http.NoBody}
			switch {
			case r.Host != chosen:
				other.Add(1)
			case denied || r.Header.Get(UDPDeliveryHeader) != UDPDeliveryH2:
				res.StatusCode = 403
			}
			return res, nil
		})
		a, b := exchange.Path{Address: chosen, Transport: tr}, exchange.Path{Address: "192.0.2.1:443", Transport: tr}
		p := &Pool{paths: [][2]exchange.Path{{a, a}, {b, b}}}
		_, win, err := p.CheckReplacementPacket(t.Context(), false, tr)
		if (err != nil) != denied || !denied && (win.Address != chosen || !win.H2) || other.Load() != 0 {
			t.Fatalf("denied=%t other=%d proof=%+v err=%v", denied, other.Load(), win, err)
		}
	}
}
