package exchange

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"
)

// Plain memory endpoint. A truncated body must never masquerade as EOF.
func TestPreviewGets(t *testing.T) {

	for _, action := range []string{"old", "HTTP3", "no adoption", "blocked upstream", "EOF before", "EOF exact", "EOF after", "wrong protocol", "ordinary credit", "duplicate GET", "duplicate adopt", "max overlap", "beyond overlap", "interrupted", "stale adopt", "cancel", "adopt", "overlap"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				proto := 2
				if action == "HTTP3" {
					proto = 3
				}
				off := 100003
				if action == "overlap" {
					off = 208 << 10
				}
				const overlap = 2 * (2*paceWindow + pageSize) / 3
				switch action {
				case "max overlap":
					off = ackStep - overlap
				case "beyond overlap":
					off = ackStep - overlap - 1
				}
				budget := off + ackStep + pageSize
				n := flowCredit - 23
				switch action {
				case "EOF before":
					n = budget - 1
				case "EOF exact":
					n = budget
				case "EOF after":
					n = budget + 1
				}
				data := make([]byte, n)
				for i := range data {
					data[i] = byte(i * 19 % 251)
				}
				ctxS, abort := context.WithCancel(t.Context())
				defer abort()
				s := &Session{ctx: ctxS, flow: &flowBuffer{pages: make([][]byte, flowCredit/pageSize)}, outEOF: action != "blocked upstream", changed: make(chan struct{})}
				s.flow.append(data)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				r := flowRequest("GET", fmt.Sprintf("/flow/%d", off)).WithContext(ctx)
				r.ProtoMajor = proto
				if action != "old" {
					r.Header.Set(previewHeader, "1")
				}
				if action == "duplicate GET" {
					r.Header.Add(previewHeader, "1")
				}
				rec := httptest.NewRecorder()
				done := make(chan struct{})
				begin := time.Now()
				go func() {
					defer close(done)
					s.serveFlow(rec, r, fmt.Sprintf("flow/%d", off), false)
				}()
				synctest.Wait()
				post := func(at, protocol int, headers ...string) {
					key := fmt.Sprintf("flow/%d", at)
					p := flowRequest("POST", "/"+key)
					p.ProtoMajor = protocol
					for _, v := range headers {
						p.Header.Add(previewHeader, v)
					}
					rw := httptest.NewRecorder()
					s.serveFlow(rw, p, key, false)
					if rw.Code != 204 {
						t.Fatalf("POST=%d", rw.Code)
					}
					synctest.Wait()
				}
				switch action {
				case "max overlap", "beyond overlap":
					post(ackStep, 5-proto)
					// More activity must not renew a paused preview forever.
					for i := range 7 {
						time.Sleep(time.Second / 4)
						post(ackStep+i+1, 5-proto)
					}
				case "interrupted":
					abort()
				case "overlap":
					// Only a new delivery on the winning path can lift the cap.
					post(ackStep, 5-proto)
					if wire := rec.Body.Len(); wire != (ackStep/pageSize+1)*(pageSize+4) {
						t.Fatalf("preview delivered %d bytes", wire)
					}
					post(ackStep+1, proto, "adopt")
				case "adopt":
					post(ackStep, proto, "adopt")
				case "stale adopt":
					post(off, proto, "adopt")
				case "duplicate adopt":
					post(ackStep, proto, "adopt", "adopt")
				case "ordinary credit":
					post(ackStep, proto)
				case "wrong protocol":
					post(ackStep, 5-proto, "adopt")
				case "cancel":
					cancel()
				}
				<-done
				elapsed := time.Since(begin)
				want, final, wait := budget, uint32(rotateFrame), 2*time.Second
				switch action {
				case "HTTP3", "duplicate GET", "old", "EOF before", "EOF exact", "adopt", "overlap":
					want, final, wait = n, endFrame, 0
				case "cancel", "interrupted":
					final, wait = 0, 0
				}
				if rec.Code != 200 || elapsed != wait {
					t.Errorf("GET=%d time=%v want %v", rec.Code, elapsed, wait)
				}
				consumed := off
				var code uint32
				for rec.Body.Len() > 0 {
					if err := binary.Read(rec.Body, binary.BigEndian, &code); err != nil {
						t.Fatal(err)
					}
					if code > pageSize {
						break
					}
					if code == 0 || consumed+int(code) > n || !bytes.Equal(rec.Body.Next(int(code)), data[consumed:consumed+int(code)]) {
						t.Fatal("invalid frame at", consumed)
					}
					consumed += int(code)
					code = 0
				}
				if rec.Body.Len() != 0 || code != final || consumed != want {
					t.Fatalf("consumed=%d tail=%d code=%x want %d/%x", consumed, rec.Body.Len(), code, want, final)
				}
			})
		})
	}
}

func TestPreviewPost(t *testing.T) {
	c := NewDualClient([2]Path{}, [2]Path{}, time.Second)
	for i := range c.paths {
		c.paths[i] = Path{Address: "localhost", Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.Method != "POST" {
				return nil, io.ErrUnexpectedEOF
			}
			got := exact(r.Header, previewHeader, "adopt")
			want := r.URL.Path == "/"+c.id+"/flow/9" && i == 3
			if got != want {
				t.Errorf("path %d %s marked %t want %t", i, r.URL.Path, got, want)
			}
			return &http.Response{StatusCode: 204, ProtoMajor: 3 - i%2, TLS: testState(), Body: http.NoBody}, nil
		})}
	}
	c.preview.Store(&previewCredit{path: 3, after: 8})
	for _, r := range []struct {
		i   int
		key string
	}{{3, "/abort"}, {3, "/flow/8"}, {3, "/flow/5"}, {1, "/flow/9"}, {2, "/flow/9"}, {3, "/flow/9"}, {3, "/flow/10"}} {
		if _, _, err := c.request(t.Context(), r.i, "POST", r.key, nil, false); err != nil {
			t.Fatal(err)
		}
	}
}
