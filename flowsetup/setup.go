// Package flowsetup exposes Continuity's SSH gateway pairing and upgrade command
// so Celare can embed it directly without shipping a separate macOS helper binary.
package flowsetup

import (
	"context"

	"github.com/Mergemat/continuity/internal/setup"
)

// ErrPortTaken indicates the requested gateway port on the VPS is already in use
// or belongs to another pairing.
var ErrPortTaken = setup.ErrPortTaken

// Run executes `continuity setup` with the given arguments.
func Run(ctx context.Context, args []string) error {
	return setup.Run(ctx, args)
}
