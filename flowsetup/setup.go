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

// Editor verifies an offline profile through Celare and saves it with a
// rollback action. This keeps config parsing and edits in a single package.
type Editor = setup.Editor

// Edit changes an existing Flow pairing over SSH.
func Edit(ctx context.Context, args []string, editor Editor) error {
	return setup.RunWithEditor(ctx, args, &editor)
}

// ResolverIP returns the public IP of a supported DNS-over-HTTPS resolver.
func ResolverIP(server string) (string, error) { return setup.ResolverIP(server) }
