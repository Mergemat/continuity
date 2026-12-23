package flowbridge

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"github.com/Mergemat/continuity/internal/capacity"
	"syscall"
)

var errSocket = errors.New("expected a connected Unix socket pair")

// socket owns fd on every path. Check the family and peer before FileConn
// duplicates the descriptor, so a non-Unix socket is never used for replies.
func socket(fd int) (*net.UnixConn, int, error) {
	syscall.CloseOnExec(fd)
	f := os.NewFile(uintptr(fd), "managed-flow")
	if f == nil {
		return nil, 0, errSocket
	}
	defer f.Close()
	kind, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
	if err != nil || (kind != syscall.SOCK_STREAM && kind != syscall.SOCK_DGRAM) {
		return nil, 0, errSocket
	}
	for _, get := range []func(int) (syscall.Sockaddr, error){syscall.Getsockname, syscall.Getpeername} {
		addr, err := get(fd)
		if a, ok := addr.(*syscall.SockaddrUnix); err != nil || !ok || a.Name != "" {
			return nil, 0, errSocket
		}
	}
	if kind == syscall.SOCK_STREAM {
		for _, opt := range []int{syscall.SO_SNDBUF, syscall.SO_RCVBUF} {
			for _, sz := range []int{512 << 10, 256 << 10, 128 << 10} {
				if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, opt, sz) == nil {
					break
				}
			}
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
	if kind != syscall.SOCK_DGRAM {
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
	messages, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return -1
	}
	for _, m := range messages {
		if m.Header.Level != syscall.SOL_SOCKET || m.Header.Type != syscall.SCM_RIGHTS {
			valid = false
			continue
		}
		if len(m.Data) != 4 {
			valid = false
		}
		rights, err := syscall.ParseUnixRights(&m)
		if err != nil {
			valid = false
			continue
		}
		for _, received := range rights {
			if fd != -1 {
				syscall.Close(received)
				valid = false
			} else {
				fd = received
			}
		}
	}
	if !valid && fd != -1 {
		syscall.Close(fd)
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
		if n != 0 || !errors.Is(err, syscall.ENOBUFS) {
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
				syscall.Close(fd)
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
		truncated := flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0
		if truncated || !ok || udp != (kind == syscall.SOCK_DGRAM) ||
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
