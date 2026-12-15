package relay

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// A separate connection per association keeps its lifetime tied to SOCKS
// control, independent of the resumable TCP session pool.
func openUDP(parent context.Context, cfg *tls.Config, remote string) (*quic.Conn, *http3.RequestStream, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	addr, err := netip.ParseAddrPort(remote)
	if err != nil {
		return nil, nil, err
	}
	tlsConfig := cfg.Clone()
	tlsConfig.ServerName = addr.Addr().Unmap().String()
	tlsConfig.NextProtos = []string{http3.NextProtoH3}
	conn, err := quic.DialAddr(ctx, remote, tlsConfig, &quic.Config{EnableDatagrams: true, MaxIdleTimeout: udpIdle})
	if err != nil {
		return nil, nil, err
	}
	ok := false
	defer func() {
		if !ok {
			conn.CloseWithError(0, "")
		}
	}()
	tr := http3.Transport{EnableDatagrams: true, DisableCompression: true, MaxResponseHeaderBytes: 8192}
	h := tr.NewClientConn(conn)
	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case <-h.Context().Done():
		return nil, nil, h.Context().Err()
	case <-h.ReceivedSettings():
	}
	if !h.Settings().EnableExtendedConnect || !h.Settings().EnableDatagrams {
		return nil, nil, ErrDenied
	}
	s, err := h.OpenRequestStream(ctx)
	if err != nil {
		return nil, nil, err
	}
	deadline, _ := ctx.Deadline()
	s.SetDeadline(deadline)
	req, err := http.NewRequest(http.MethodConnect, "https://"+remote+udpPath, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Proto = udpProtocol
	if err = s.SendRequestHeader(req); err != nil {
		return nil, nil, err
	}
	res, err := s.ReadResponse()
	if err != nil {
		return nil, nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, nil, ErrDenied
	}
	s.SetDeadline(time.Time{})
	ok = true
	return conn, s, nil
}

func associate(parent context.Context, control *net.TCPConn, expected netip.AddrPort, cfg *tls.Config, config ClientConfig) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	local, err := net.ListenUDP("udp", &net.UDPAddr{IP: control.LocalAddr().(*net.TCPAddr).IP})
	if err != nil {
		socksReply(control, 1)
		return
	}
	defer local.Close()
	started := time.Now()
	var sent, received, dropped atomic.Uint64
	established := false
	alternate := false
	if config.Stats {
		defer func() {
			json.NewEncoder(os.Stderr).Encode(map[string]any{
				"udp": true, "established": established, "alternate": alternate,
				"durationMs": time.Since(started).Milliseconds(), "sent": sent.Load(), "received": received.Load(), "localDrops": dropped.Load(),
			})
		}()
	}
	conn, s, err := openUDP(ctx, cfg, config.Remote)
	if err != nil && err != ErrDenied && config.AlternateRemote != "" && ctx.Err() == nil {
		alternate = true
		conn, s, err = openUDP(ctx, cfg, config.AlternateRemote)
	}
	if err != nil {
		socksReply(control, 5)
		return
	}
	response := udpHeader(nil, local.LocalAddr().(*net.UDPAddr).AddrPort())
	response[0] = 5
	if _, err = control.Write(response); err != nil {
		conn.CloseWithError(0, "")
		return
	}
	established = true
	var peer atomic.Pointer[netip.AddrPort]
	var workers sync.WaitGroup
	workers.Go(func() {
		var b [1]byte
		control.Read(b[:])
		cancel()
	})
	workers.Go(func() {
		var b [1]byte
		s.Read(b[:])
		cancel()
	})
	workers.Go(func() {
		defer cancel()
		receivePackets(ctx, s, func(_ netip.AddrPort, packet, _ []byte) {
			if p := peer.Load(); p != nil {
				if _, err := local.WriteToUDPAddrPort(packet, *p); err == nil {
					received.Add(1)
				} else {
					dropped.Add(1)
				}
			}
		})
	})
	stop := context.AfterFunc(ctx, func() { local.Close(); conn.CloseWithError(0, "") })
	defer stop()
	sender := packetSender{stream: s}
	var buf [maxPacket + 1]byte
	for ctx.Err() == nil {
		n, from, err := local.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			break
		}
		if from.Addr().Unmap() != expected.Addr() || (expected.Port() != 0 && from.Port() != expected.Port()) {
			dropped.Add(1)
			continue
		}
		if _, _, ok := parseUDP(buf[:n]); !ok {
			dropped.Add(1)
			continue
		}
		if peer.Load() == nil {
			expected = from
			peer.Store(&expected)
		}
		if sender.send(buf[:n]) != nil {
			break
		}
		sent.Add(1)
	}
	cancel()
	control.Close()
	conn.CloseWithError(0, "")
	workers.Wait()
}
