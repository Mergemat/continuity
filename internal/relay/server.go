package relay

import (
	"context"

	"continuity.local/continuity/internal/identity"
	"continuity.local/continuity/internal/link"
)

type ServerConfig struct {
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
	policies := make(map[identity.Pin]Policy)
	for i, pin := range pins {
		policies[pin], err = config.Devices[i].policy()
		if err != nil {
			return err
		}
	}
	gateway := NewGateway(ctx, policies)
	defer gateway.Close()
	return b.Serve(ctx, cfg, gateway, nil)
}
