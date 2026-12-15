// Command packet-lab is a short-lived, one-device Continuity gateway.
// Synthetic targets terminate inside this process. It has no Internet dialer.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Mergemat/continuity/exchange"
	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/labtrace"
	"github.com/Mergemat/continuity/internal/link"
	"github.com/Mergemat/continuity/internal/ports"
	"github.com/Mergemat/continuity/internal/relay"
)

func main() {
	listen := flag.String("listen", "", "IP:port")
	alternate := flag.String("alternate", "", "second IP:port on the same host")
	peer := flag.String("peer", "", "client public certificate")
	id := flag.String("id", "", "new temporary server identity prefix")
	partial := flag.Bool("partial-frame", false, "delay one frame in each large synthetic download")
	repeat := flag.Bool("repeat-frames", false, "delay a frame at every 256 KiB boundary, including resumed GETs")
	carrier := flag.String("stream-carrier", "", "offer ordered UDP on h2 or h3 only")
	stats := flag.Bool("udp-stats", false, "write aggregate UDP timing windows to stderr")
	replyBuffer := flag.Int("reply-buffer-kib", 0, "requested UDP reply receive buffer in KiB (0 keeps the system default, or 32, 64, 128, 256)")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, *listen, *alternate, *peer, *id, *partial, *repeat, *carrier, *stats, *replyBuffer); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func serve(parent context.Context, listen, alternate, peer, id string, partial, repeat bool, carrier string, stats bool, replyBufferKiB int) error {
	started := time.Now()
	switch replyBufferKiB {
	case 0, 32, 64, 128, 256:
	default:
		return errors.New("-reply-buffer-kib must be 0, 32, 64, 128 or 256")
	}
	if carrier != "" && (carrier != "h2" && carrier != "h3" || partial || repeat) {
		return errors.New("expected h2 or h3 without a frame fault")
	}
	ctx, cancel := context.WithTimeout(parent, 15*time.Minute)
	defer cancel()
	if id == "" || peer == "" {
		return errors.New("missing identity or client certificate")
	}
	var ips string
	for _, addr := range []string{listen, alternate} {
		if addr == "" && ips != "" {
			break
		}
		a, err := netip.ParseAddrPort(addr)
		if err != nil || a.Port() < 1024 || a.Addr().IsUnspecified() {
			return errors.New("expected explicit IP and unprivileged port")
		}
		if ips != "" {
			ips += ","
		}
		ips += a.Addr().String()
	}
	if err := identity.Generate(id, ips); err != nil {
		return err
	}
	defer os.Remove(id + ".key")
	defer os.Remove(id + ".pem")
	cfg, pins, err := identity.Load(id, []string{peer}, true)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer echo.Close()
	var traces receipts
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go traces.respond(c)
		}
	}()
	go traces.echoUDP(echo, started)
	extra, err := ports.Parse("8443", "3478")
	if err != nil {
		return err
	}
	udpStats, stop := relay.StartGatewayUDPLog(stats, os.Stderr)
	defer stop()
	policy := relay.Policy{
		UDPStats: udpStats,
		Web:      true, Extra: extra, Limit: 16,
		Dial: func(ctx context.Context, dst string) (exchange.Endpoint, error) {
			if dst != "1.1.1.1:8443" {
				return nil, relay.ErrDenied
			}
			c, e := new(net.Dialer).DialContext(ctx, "tcp4", listener.Addr().String())
			if e != nil {
				return nil, e
			}
			return c.(*net.TCPConn), nil
		},
		DialUDP: func(dst netip.AddrPort) (*net.UDPConn, error) {
			if dst != netip.MustParseAddrPort("1.1.1.1:3478") {
				return nil, relay.ErrDenied
			}
			return dialReplyUDP(echo.LocalAddr().(*net.UDPAddr), replyBufferKiB)
		},
	}
	g := relay.NewGateway(ctx, map[identity.Pin]relay.Policy{pins[0]: policy})
	defer g.Close()
	b, err := link.Listen(listen, listen, alternate)
	if err != nil {
		return err
	}
	defer b.Close()
	if partial || repeat {
		return b.Serve(ctx, cfg, partialGateway{g, repeat}, nil)
	}
	if carrier != "" {
		return b.Serve(ctx, cfg, carrierGrant{g, carrier == "h2"}, nil)
	}
	return b.Serve(ctx, cfg, g, nil)
}

// Only the gateway's connected synthetic reply socket gets the requested
// receive buffer. The echo listener and carrier sockets retain their defaults.
func dialReplyUDP(addr *net.UDPAddr, replyBufferKiB int) (*net.UDPConn, error) {
	c, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		return nil, err
	}
	if replyBufferKiB != 0 {
		if err := c.SetReadBuffer(replyBufferKiB << 10); err != nil {
			c.Close()
			return nil, err
		}
	}
	return c, nil
}

func (s *receipts) echoUDP(echo *net.UDPConn, started time.Time) {
	var data [2049]byte
	for {
		n, src, err := echo.ReadFromUDP(data[:])
		received := time.Since(started)
		if err != nil {
			return
		}
		if n == 0 || n > 2048 {
			continue
		}
		if n == labtrace.TimedSize {
			labtrace.StampTimed(data[:n], received, time.Since(started))
		}
		written, err := echo.WriteToUDP(data[:n], src)
		s.record(data[:n], err == nil && written == n)
	}
}

// The initial grant is only a hint. A handover can try a different
// carrier without another probe, so limit ordered attachments too.
type carrierGrant struct {
	*relay.Gateway
	h2 bool
}

func (g carrierGrant) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	probe := r.Method == http.MethodHead && r.URL.Path == "/packet"
	attachment := r.URL.Path == "/udp" && (r.Method == http.MethodPost || r.Method == http.MethodConnect)
	if (probe || attachment) && r.Header.Get(link.UDPDeliveryHeader) != "" && (r.ProtoMajor == 2) != g.h2 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	g.Gateway.ServeHTTP(w, r)
}

// A fresh 32-byte challenge and two big-endian lengths precede a bounded
// upload. Return the challenge, a checksum of the upload, then download
// bytes plus their checksum. No external application data is accepted.
func (s *receipts) respond(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(165 * time.Second))
	var h [40]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return
	}
	if binary.BigEndian.Uint64(h[32:]) == labtrace.BatchQuery {
		replies, complete := s.consumeBatch([32]byte(h[:32]))
		if !complete {
			return
		}
		for i := range replies {
			if _, err := c.Write(replies[i][:]); err != nil {
				return
			}
		}
		return
	}
	if binary.BigEndian.Uint64(h[32:]) == labtrace.Query {
		if r, ok := s.lookup(labtrace.ID(h[:24])); ok {
			b := r.Encode([32]byte(h[:32]))
			c.Write(b[:])
		}
		return
	}
	up, down := binary.BigEndian.Uint32(h[32:]), binary.BigEndian.Uint32(h[36:])
	// The interactive fixture is bounded below the first injection point.
	// Both sentinel lengths must be present. Echo exactly 96 fixed records.
	if up == ^uint32(0) && down == ^uint32(0) {
		c.SetDeadline(time.Now().Add(330 * time.Second))
		var record [2048]byte
		for range 96 {
			if _, err := io.ReadFull(c, record[:]); err != nil {
				return
			}
			if _, err := c.Write(record[:]); err != nil {
				return
			}
		}
		return
	}
	if up > 4<<20 || down > 8<<20 {
		return
	}
	hash := sha256.New()
	if _, err := io.CopyN(hash, c, int64(up)); err != nil {
		return
	}
	if _, err := c.Write(hash.Sum(h[:32])); err != nil {
		return
	}
	hash.Reset()
	if _, err := io.CopyN(io.MultiWriter(c, hash), rand.Reader, int64(down)); err != nil {
		return
	}
	c.Write(hash.Sum(nil))
}
