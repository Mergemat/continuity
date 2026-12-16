package setup

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/Mergemat/continuity/internal/buildinfo"
	"golang.org/x/sys/unix"
)

// Extend only alongside the explicit remote compatibility table.
const upgradeRelease = "0.2.6"

// Require the saved profile and both verified identities. This path never
// creates, re-pins, edits, activates or upgrades anything on the Mac.
func existingPairing(dir string, o *options) ([]byte, error) {
	cfg, err := readCelare(dir)
	if err != nil {
		return nil, err
	}
	if err := checkAlternate(o.address, o.alternate); err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, errors.New("no saved Celare configuration")
	}
	endpoint, err := cfg.profile(o.name, o.device, o.profileQuery())
	if err != nil || !endpoint.IsValid() || int(endpoint.Port()) != o.port ||
		o.previous.IsValid() && o.previous != endpoint ||
		o.address != "" && o.address != endpoint.Addr().String() {
		return nil, errors.New("use the original name, SSH destination, addresses (including --alternate if used), ports and destination policy")
	}
	fd, err := openDeviceDir(dir, o.device, false)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	device, gateway, err := devicePins(fd, false)
	if err != nil {
		return nil, err
	}
	o.address = endpoint.Addr().String()
	if !o.matchesGateway(gateway) {
		return nil, errors.New("the original pinned gateway certificate must match the saved addresses")
	}
	o.pinned = gateway
	return publicPEM(device), nil
}

func upgradeGateway(ctx context.Context, dir string, o options, in *bufio.Reader, out io.Writer) error {
	if !o.yes {
		if err := confirm(in, out, fmt.Sprintf("Upgrade the gateway to %s and allow a restart?", buildinfo.Version)); err != nil {
			return err
		}
	}
	cert, err := existingPairing(dir, &o)
	if err != nil {
		return err
	}
	if _, err := provision(ctx, o, cert, out); err != nil {
		return fmt.Errorf("%w. Retry with the same --upgrade-gateway command to recover an interrupted upgrade", err)
	}
	fmt.Fprintf(out, "The paired gateway is running %s and listening on TCP and UDP %d. Test it with celare nodes test %q.\n", buildinfo.Version, o.port, o.name)
	return nil
}
