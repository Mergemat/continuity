package link

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// CheckPacket asks the pinned gateway to confirm device permissions. A
// response comes from the same bound pool that will carry application data.
func (p *Pool) CheckPacket(parent context.Context, udp bool) error {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	count := 2 * len(p.paths)
	answers := make(chan bool, count)
	for _, pair := range p.paths {
		for _, path := range pair {
			go func() {
				req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+path.Address+"/packet", nil)
				if err != nil {
					answers <- false
					return
				}
				if udp {
					req.Header.Set("Continuity-UDP", "1")
				}
				resp, err := path.Transport.RoundTrip(req)
				if err != nil {
					answers <- false
					return
				}
				resp.Body.Close()
				answers <- resp.StatusCode == 204 && resp.Header.Get("Continuity-Packet") == "1"
			}()
		}
	}
	for range count {
		select {
		case ok := <-answers:
			if ok {
				return nil
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return errors.New("no authenticated gateway granted packet access")
}
