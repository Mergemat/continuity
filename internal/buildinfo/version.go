// Package buildinfo holds build identifiers for the gateway and packet core.
package buildinfo

import "fmt"

// Release builds set these values with the Go linker's -X flag.
var (
	Version        = "dev"
	Commit         = "unknown"
	MacCoreSHA256  string
	GatewaysSHA256 string
)

// PrintVersion handles the version option before any key, device or network I/O.
func PrintVersion(command string, args []string) bool {
	if len(args) != 1 || args[0] != "--version" && args[0] != "-version" {
		return false
	}
	fmt.Printf("%s %s (%s)\n", command, Version, Commit)
	return true
}
