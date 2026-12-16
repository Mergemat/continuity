package flowbridge

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"github.com/Mergemat/continuity/internal/capacity"
	"golang.org/x/sys/unix"
)

var errSocket = errors.New("expected a connected Unix socket pair")

// socket owns fd on every path. Check the family and peer before FileConn
// duplicates the descriptor, so a non-Unix socket is never used for replies.
func socket(fd int) (*net.UnixConn, int, error) {
	unix.CloseOnExec(fd)
	f := os.NewFile(uintptr(fd), "managed-flow")
	if f == nil {
		return nil, 0, errSocket
	}
	defer f.Close()
	kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || (kind != unix.SOCK_STREAM && kind != unix.SOCK_DGRAM) {
		return nil, 0, errSocket
	}
	for _, get := range []func(int) (unix.Sockaddr, error){unix.Getsockname, unix.Getpeername} {
		addr, err := get(fd)
		if a, ok := addr.(*unix.SockaddrUnix); err != nil || !ok || a.Name != "" {
			return nil, 0, errSocket
		}
	}
	c, err := net.FileConn(f)
	if err != nil {
		return nil, 0, err
	}
	u, ok := c.(*net.UnixConn)
	if !ok {
		c.Close()
		return nil, 0, errSocket
	}
	return u, kind, nil
}

// Open takes ownership of the inherited control descriptor.
func Open(fd int) (*net.UnixConn, error) {
	c, kind, err := socket(fd)
	if err != nil {
		return nil, err
	}
	if kind != unix.SOCK_DGRAM {
		c.Close()
		return nil, errors.New("expected a managed datagram control socket")
	}
	return c, nil
}

// Consume every SCM_RIGHTS message, including on rejected datagrams.
// A message with multiple descriptors has no unambiguous reply socket.
func oneRight(oob []byte) int {
	fd := -1
	valid := true
	for len(oob) != 0 {
		if len(oob) < unix.CmsgLen(0) {
			valid = false
			break
		}
		h, data, rest, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			valid = false
			break
		}
		oob = rest
		if h.Level != unix.SOL_SOCKET || h.Type != unix.SCM_RIGHTS {
			valid = false
			continue
		}
		if len(data) != 4 {
			valid = false
		}
		m := unix.SocketControlMessage{Header: h, Data: data[:len(data)/4*4]}
		rights, err := unix.ParseUnixRights(&m)
		if err != nil {
			valid = false
			continue
		}
		for _, received := range rights {
			if fd != -1 {
				unix.Close(received)
				valid = false
			} else {
				fd = received
			}
		}
	}
	if !valid && fd != -1 {
		unix.Close(fd)
		return -1
	}
	return fd
}

func acknowledge(c *net.UnixConn, status byte) bool {
	if err := c.SetWriteDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
		return false
	}
	n, err := c.Write([]byte{status})
	return err == nil && n == 1 && c.SetWriteDeadline(time.Time{}) == nil
}

// Darwin can return ENOBUFS immediately when Celare's receive queue fills.
// Give the router a short chance to drain a burst. Only a wholly unsent
// datagram is safe to repeat, and a stuck reader must not hold up the flow.
type udpReplies struct {
	net.Conn
	ctx context.Context
}

const replyBudget = 48 * time.Millisecond

func (c udpReplies) Write(b []byte) (int, error) {
	var retry *time.Ticker
	var until time.Time
	for {
		if err := c.ctx.Err(); err != nil {
			return 0, err
		}
		n, err := c.Conn.Write(b)
		if n != 0 || !errors.Is(err, unix.ENOBUFS) {
			return n, err
		}
		if retry == nil {
			until = time.Now().Add(replyBudget)
			retry = time.NewTicker(time.Millisecond)
			defer retry.Stop()
		}
		select {
		case <-c.ctx.Done():
			return 0, c.ctx.Err()
		case <-retry.C:
			if !time.Now().Before(until) {
				return 0, err
			}
		}
	}
}

// ServeReady owns control and all descriptors received from it. Limit covers
// TCP and UDP together, including sockets waiting for the admission byte.
func ServeReady(parent context.Context, control *net.UnixConn, h Handler, limit int, ready func()) error {
	defer control.Close()
	if limit < 1 || limit > capacity.Max || h == nil {
		return errors.New("invalid flow handler or limit")
	}
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	stop := context.AfterFunc(ctx, func() { control.Close() })
	defer func() {
		cancel()
		stop()
		workers.Wait()
	}()
	slots := make(chan struct{}, limit)
	var header [21]byte
	// Allow room to consume all rights even when the sender passes too many.
	oob := make([]byte, 64<<10)
	if ready != nil {
		ready()
	}
	for {
		n, m, flags, _, err := control.ReadMsgUnix(header[:], oob)
		fd := oneRight(oob[:m])
		if err != nil || ctx.Err() != nil {
			if fd >= 0 {
				unix.Close(fd)
			}
			if parent.Err() != nil {
				return nil
			}
			return err
		}
		if fd < 0 {
			continue
		}
		c, kind, err := socket(fd)
		if err != nil {
			continue
		}
		dst, udp, ok := destination(header[:n])
		truncated := flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0
		if truncated || !ok || udp != (kind == unix.SOCK_DGRAM) ||
			!h.Allow(dst, udp) || len(slots) == cap(slots) {
			acknowledge(c, 0)
			c.Close()
			continue
		}
		slots <- struct{}{}
		workers.Go(func() {
			defer c.Close()
			defer func() { <-slots }()
			stop := context.AfterFunc(ctx, func() { c.Close() })
			defer stop()
			if ctx.Err() != nil || !acknowledge(c, 1) {
				return
			}
			if udp {
				h.UDP(ctx, udpReplies{Conn: c, ctx: ctx}, dst)
			} else {
				h.TCP(ctx, c, dst)
			}
		})
	}
}
