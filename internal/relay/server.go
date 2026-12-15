package relay

import (
	"context"
	"io"
	"os"
	"time"

	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/link"
)

type ServerConfig struct {
	UDPStats        bool     `json:"udp_stats,omitempty"`
	AlternateListen string   `json:"alternate_listen,omitempty"`
	Identity        string   `json:"identity"`
	Listen          string   `json:"listen"`
	Devices         []Device `json:"devices"`
}

func Serve(ctx context.Context, config ServerConfig) error {
	b, err := link.Listen(config.Listen, config.Listen, config.AlternateListen)
	if err != nil {
		return err
	}
	defer b.Close()
	return serve(ctx, config, b)
}

func serve(ctx context.Context, config ServerConfig, b link.Bindings) error {
	files := make([]string, len(config.Devices))
	for i, d := range config.Devices {
		files[i] = d.Certificate
	}
	cfg, pins, err := identity.Load(config.Identity, files, true)
	if err != nil {
		return err
	}
	stats, stop := StartGatewayUDPLog(config.UDPStats, os.Stderr)
	defer stop()
	policies := make(map[identity.Pin]Policy)
	for i, pin := range pins {
		p, err := config.Devices[i].policy()
		if err != nil {
			return err
		}
		p.UDPStats = stats
		policies[pin] = p
	}
	gateway := NewGateway(ctx, policies)
	defer gateway.Close()
	return b.Serve(ctx, cfg, gateway, nil)
}

// StartGatewayUDPLog shares one aggregate across the server's policies.
// Stop after closing the gateway so its workers can finish reporting.
func StartGatewayUDPLog(enabled bool, w io.Writer) (*GatewayUDPStats, func()) {
	if !enabled {
		return nil, func() {}
	}
	s := new(GatewayUDPStats)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.WriteToLog(ctx, w, 5*time.Second)
	}()
	return s, func() {
		cancel()
		// A blocked stderr pipe must not prevent process shutdown.
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	}
}
