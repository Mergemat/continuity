//go:build !darwin

package relay

import "net"

func uploadBacklog(c net.Conn) *backlog {
	return newBacklog(sendQueue(c))
}

func observeDelivery(net.Conn) func() deliverySample { return nil }
