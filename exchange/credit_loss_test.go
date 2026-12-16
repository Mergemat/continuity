package exchange

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// A lost receipt for an older cursor is harmless once a higher cursor
// has been accepted. A later POST can still time out or be rejected.
// Local delivery and an in-flight POST do not confirm a cursor.
func TestSupersededCreditLoss(t *testing.T) {
	for _, kind := range []string{"post", "resume", "unconfirmed", "denied", "pending", "old denied", "new denied", "both timed out"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var framed bytes.Buffer
				page := bytes.Repeat([]byte{42}, pageSize)
				total := 2 * ackStep
				if kind == "resume" {
					total = ackStep + pageSize
				} else if kind == "unconfirmed" {
					total = ackStep
				}
				for n := 0; n < total; n += pageSize {
					binary.Write(&framed, binary.BigEndian, uint32(len(page)))
					framed.Write(page)
				}
				// Force the old POST onto the wire before the next receipt.
				// An unsent old credit can legitimately be skipped.
				oldStarted := make(chan struct{})
				var once sync.Once
				var c *Client
				late := kind == "pending" || kind == "old denied" || kind == "new denied" || kind == "both timed out"
				p := Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					_, key, _ := strings.Cut(r.URL.Path, "/flow")
					switch {
					case r.Method == "POST" && key == partKey(ackStep):
						once.Do(func() { close(oldStarted) })
						time.Sleep(100 * time.Millisecond)
						if kind == "denied" || kind == "old denied" {
							return &http.Response{StatusCode: 403, ProtoMajor: 2, TLS: testState(), Body: http.NoBody}, nil
						}
						if late {
							return nil, context.DeadlineExceeded
						}
						return nil, io.ErrUnexpectedEOF
					case r.Method == "POST" && key == partKey(uint64(total)):
						<-oldStarted
						if late {
							select {
							case <-time.After(400 * time.Millisecond):
							case <-r.Context().Done():
								return nil, r.Context().Err()
							}
							if c.confirmed.Load() != 0 {
								t.Errorf("unconfirmed credit advanced to %d", c.confirmed.Load())
							}
							if kind == "new denied" {
								return &http.Response{StatusCode: 403, ProtoMajor: 2, TLS: testState(), Body: http.NoBody}, nil
							}
							if kind == "both timed out" {
								return nil, context.DeadlineExceeded
							}
						}
						return &http.Response{StatusCode: 204, ProtoMajor: 2, TLS: testState(), Body: http.NoBody}, nil
					case r.Method == "GET":
						if key != "/0" {
							<-oldStarted
						}
						var body io.Reader = &heldFrame{r.Context(), time.Second, bytes.NewReader([]byte{255, 255, 255, 255})}
						if key == "/0" {
							if kind == "resume" {
								body = &heldFrame{r.Context(), 10 * time.Millisecond, bytes.NewReader(nil)}
							}
							body = io.MultiReader(&framed, body)
						} else if kind != "resume" || key != partKey(uint64(total)) {
							t.Errorf("unexpected GET %s", key)
						}
						h := make(http.Header)
						h.Set(flowHeader, flowVersion)
						return &http.Response{StatusCode: 200, ProtoMajor: 2, TLS: testState(), Header: h, Body: io.NopCloser(body)}, nil
					default:
						t.Errorf("unexpected request %s %s", r.Method, key)
						return nil, io.ErrUnexpectedEOF
					}
				})}
				c = NewClient([2]Path{p, p}, 12*time.Second)
				c.streaming.Store(true)
				for i := range c.paths {
					c.ready[i].Store(true)
					c.negotiated[i].Store(true)
				}
				ep := new(memory)
				err := c.downloadFlow(t.Context(), ep)
				var want error
				switch kind {
				case "denied", "old denied", "new denied":
					want = errRejected
				case "unconfirmed":
					want = io.ErrUnexpectedEOF
				case "both timed out":
					want = context.DeadlineExceeded
				}
				if want != nil {
					if !errors.Is(err, want) {
						t.Fatalf("got %v, want %v", err, want)
					}
					return
				}
				if err != nil {
					t.Fatalf("download stopped after %d bytes despite newer credit: %v", ep.dst.Len(), err)
				}
				if late && c.confirmed.Load() != uint64(total) {
					t.Fatalf("confirmed %d, want %d", c.confirmed.Load(), total)
				}
				if !bytes.Equal(ep.dst.Bytes(), bytes.Repeat(page, total/pageSize)) {
					t.Fatal("incorrect download")
				}
			})
		})
	}
}
