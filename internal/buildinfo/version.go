// Package buildinfo holds build identifiers for the three commands.
package buildinfo

import "fmt"

// Release builds set these values with the Go linker's -X flag.
var (
	Version = "dev"
	Commit  = "unknown"

	// The release CLI pins the signed universal executable that it
	// installs for Celare. The Mac core is built and signed first.
	MacCoreSHA256 string

	// The Mac client pins each Linux archive and its continuity executable.
	// An installed gateway can then be checked without a second download.
	LinuxAMD64SHA256       string
	LinuxARM64SHA256       string
	LinuxAMD64BinarySHA256 string
	LinuxARM64BinarySHA256 string
)

// PrintVersion handles the version option before any key, device or network I/O.
func PrintVersion(command string, args []string) bool {
	if len(args) != 1 || args[0] != "--version" && args[0] != "-version" {
		return false
	}
	fmt.Printf("%s %s (%s)\n", command, Version, Commit)
	return true
}
