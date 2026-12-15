package exchange

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestCombinedOpen(t *testing.T) {
	for _, mode := range []string{"normal", "response lost", "stream cut", "unadvertised", "rejected", "missing proof", "stale"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			payload := make([]byte, 2*flowCredit+513)
			rand.Read(payload)
			initial := payload[:MaxPrefix]
			suffix := payload[MaxPrefix:]
			service := &memory{src: bytes.NewReader(payload)}
			session := NewSession(ctx, service)
			defer session.Close()
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.TLS = testState()
				if r.Header.Get("Exchange-Target") == "example.test:443" {
					w.Header().Set("Exchange-Connected", "1")
				}
				session.ServeHTTP(w, r)
			}))
			server.EnableHTTP2 = true
			server.StartTLS()
			defer server.Close()
			var starts atomic.Int32
			tr := server.Client().Transport
			route := Path{Address: server.Listener.Addr().String(), Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				res, err := tr.RoundTrip(r)
				if !IsStart(r) || err != nil {
					return res, err
				}
				starts.Add(1)
				switch mode {
				case "response lost":
					res.Body.Close()
					return nil, io.ErrUnexpectedEOF
				case "stream cut":
					res.Body = limitedBody{io.LimitReader(res.Body, pageSize+7), res.Body}
				case "rejected":
					res.StatusCode = 403
				case "missing proof":
					res.Header.Del("Exchange-Connected")
				}
				return res, nil
			})}
			c := NewClient([2]Path{route, route}, 2*time.Second)
			c.History = new(PathHistory)
			if mode != "unadvertised" {
				c.rememberStart(0)
			}
			if mode == "stale" {
				c.History.startUntil[0] = time.Now().Add(-time.Second)
			}
			ep := &memory{src: bytes.NewReader(suffix)}
			err := c.ConnectPrefix(ctx, ep, "example.test:443", initial)
			if mode == "rejected" || mode == "missing proof" {
				if !errors.Is(err, errRejected) || ep.dst.Len() != 0 || starts.Load() != 1 {
					t.Fatal("accepted an invalid response", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			session.Close()
			if !bytes.Equal(payload, service.dst.Bytes()) || !bytes.Equal(payload, ep.dst.Bytes()) {
				t.Fatal("lost or duplicated bytes", service.dst.Len(), ep.dst.Len())
			}
			expected := mode != "unadvertised" && mode != "stale"
			if (starts.Load() == 1) != expected || c.StartedWithPrefix() != (expected && mode != "response lost") {
				t.Fatal("wrong start mode", mode, starts.Load())
			}
			if _, retries := c.Counts(); (retries > 0) != (mode == "stream cut" || mode == "response lost") {
				t.Fatal("unexpected retry", retries)
			}
		})
	}
}

func TestPrefixSize(t *testing.T) {
	for _, size := range []int{0, MaxPrefix + 1} {
		c := NewClient([2]Path{}, time.Second)
		if err := c.ConnectPrefix(t.Context(), new(memory), "", make([]byte, size)); err == nil {
			t.Fatal("invalid size accepted", size)
		}
	}
}
