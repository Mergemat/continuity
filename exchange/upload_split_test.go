package exchange

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

type splitUploadInput struct {
	*memory
	sizes []int
}

func (s *splitUploadInput) Read(p []byte) (int, error) {
	if len(s.sizes) == 0 {
		return 0, io.EOF
	}
	n := s.sizes[0]
	s.sizes = s.sizes[1:]
	return s.memory.Read(p[:n])
}

// Force a full shared budget while two tiny writes wait on a single
// prefix session. The first receipt is withheld until after the second
// would have gone out. No more than 1 KiB can bypass the limiter.
func TestUploadSplitRequest(t *testing.T) {
	for _, tc := range []struct {
		name  string
		sizes []int
		want  int
	}{
		{"at limit", []int{64, 960}, 1024},
		{"over limit", []int{64, 961}, 64},
		{"third write", []int{64, 515, 24}, 579},
		{"single", []int{1024, 1}, 1024},
		{"unmanaged", []int{64, 515}, 64},
		{"no prefix", []int{64, 515}, 64},
		{"lost receipt", []int{64, 515}, 579},
		{"cancel", []int{64, 515, 24}, 579},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				dst := &memory{src: bytes.NewReader(nil)}
				s := NewSession(ctx, dst)
				defer s.Close()
				base := bufferedUploadPath(s, nil)
				gate := make(chan struct{})
				paths := [2]Path{base, base}
				var first uint64
				if tc.name != "no prefix" {
					first = 1
				}
				paths[0].Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
					res, err := base.Transport.RoundTrip(r)
					if r.Method == "PUT" && r.ContentLength > 0 && r.URL.Path[33:] == partKey(first) {
						select {
						case <-gate:
						case <-ctx.Done():
						}
						if tc.name == "lost receipt" {
							res.Body.Close()
							return nil, io.ErrUnexpectedEOF
						}
					}
					return res, err
				})
				c := NewClient(paths, 12*time.Second)
				c.PreferH2 = tc.name != "unmanaged"
				c.History = &PathHistory{}
				for i := range paths {
					if _, _, err := c.request(ctx, i, "HEAD", "", nil, false); err != nil {
						t.Fatal(err)
					}
				}
				if first == 1 {
					c.first = &firstStream{}
					if s.put(ctx, 0, []byte("prefix"), time.Now()) != 204 {
						t.Fatal("start")
					}
				}
				q := &c.History.uploads
				if err := q.acquire(ctx, initialUpload, false); err != nil {
					t.Fatal(err)
				}
				var data []byte
				for i, size := range tc.sizes {
					data = append(data, bytes.Repeat([]byte{byte(i + 1)}, size)...)
				}
				src := &splitUploadInput{&memory{src: bytes.NewReader(data)}, tc.sizes}
				done := make(chan error, 1)
				go func() { done <- c.upload(ctx, src, cancel, first) }()
				synctest.Wait()
				var want []byte
				if first == 1 {
					want = []byte("prefix")
				}
				offset := len(want)
				want = append(want, data...)
				if !bytes.Equal(dst.dst.Bytes(), want[:offset+tc.want]) {
					t.Fatalf("delivered %d bytes before budget, want %d", dst.dst.Len()-offset, tc.want)
				}
				if q.used != initialUpload {
					t.Fatal("changed existing upload credit")
				}
				if tc.name == "cancel" {
					cancel(context.Canceled)
				}
				close(gate)
				q.release(initialUpload, uploadStart, uploadStart)
				e := <-done
				checkUploadBudget(t, q, 0, 0)
				if tc.name == "cancel" {
					if e == nil {
						t.Fatal("lost cancellation")
					}
					return
				}
				_, retries := c.Counts()
				if e != nil || !s.inEOF || !bytes.Equal(dst.dst.Bytes(), want) || (retries != 0) != (tc.name == "lost receipt") || retries > 1 {
					t.Fatalf("bad delivery, eof=%t retries=%d err=%v", s.inEOF, retries, e)
				}
			})
		})
	}
}
