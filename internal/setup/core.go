package setup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/Mergemat/continuity/internal/buildinfo"
)

const corePath = "/Library/PrivilegedHelperTools/continuity-core"

func locateCore(ctx context.Context) (string, error) {
	binary, err := os.Executable()
	if err != nil {
		return "", err
	}
	binary, err = filepath.EvalSymlinks(binary)
	if err != nil {
		return "", err
	}
	core := filepath.Join(filepath.Dir(binary), "continuity-core")
	if _, err := verifySource(core, buildinfo.MacCoreSHA256); err != nil {
		return "", err
	}
	check, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if exec.CommandContext(check, "/usr/bin/codesign", "--verify", "--strict", "--all-architectures", core).Run() != nil {
		return "", errors.New("the Mac core signature is invalid. Download a fresh Continuity release")
	}
	return core, nil
}

// Never execute a candidate to identify it. An ad hoc signature alone
// cannot establish that the CLI and the core belong to the same release.
func verifySource(source, pin string) ([sha256.Size]byte, error) {
	var want [sha256.Size]byte
	if !digest.MatchString(pin) {
		return want, errors.New("this CLI has no Mac core checksum. Download the macOS release")
	}
	if _, err := hex.Decode(want[:], []byte(pin)); err != nil {
		return want, err
	}
	info, err := os.Lstat(source)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|0022) != 0 {
		return want, errors.New("keep the original executable continuity-core beside continuity in the macOS release")
	}
	if !matchesCore(source, want) {
		return want, errors.New("the Mac core checksum does not match this CLI. Restore both files from the same macOS release")
	}
	return want, nil
}

func fileDigest(file string) ([32]byte, error) {
	var result [32]byte
	f, err := os.Open(file)
	if err != nil {
		return result, err
	}
	defer f.Close()
	hash := sha256.New()
	if _, err = io.Copy(hash, f); err != nil {
		return result, err
	}
	copy(result[:], hash.Sum(nil))
	return result, nil
}

// Compare the installed file to the verified release before and after an
// update. Never run the installed helper to decide whether it supports flows.
func matchesCore(path string, want [sha256.Size]byte) bool {
	got, err := fileDigest(path)
	return err == nil && got == want
}

func safeRootFile(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid|0022) == 0
}

func runInstall(ctx context.Context, app bool, args ...string) error {
	if app {
		cmd := adminInstall(ctx, args)
		if err := cmd.Run(); err != nil {
			return errAdmin
		}
		return nil
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/sudo", append([]string{"/usr/bin/install"}, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return errAdmin
	}
	return nil
}

type coreState int

const (
	coreNoDir coreState = iota
	coreMissing
	coreDifferent
	coreCurrent
)

// Check parents before looking up the protected file. Both status and
// installation refuse links and writable paths. A read error is not an
// instruction to overwrite an existing installation.
func installedCore(path string, want [sha256.Size]byte) (coreState, error) {
	parent := filepath.Dir(path)
	for _, dir := range []string{filepath.Dir(parent), parent} {
		st, err := os.Lstat(dir)
		if dir == parent && errors.Is(err, os.ErrNotExist) {
			return coreNoDir, nil
		}
		if err != nil || !st.IsDir() || !safeRootFile(st) {
			return 0, errors.New("verify the ownership and permissions of /Library/PrivilegedHelperTools")
		}
	}
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return coreMissing, nil
	}
	if err != nil || !st.Mode().IsRegular() || !safeRootFile(st) || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		return 0, errors.New("cannot verify the protected continuity-core installation. Check ownership and permissions")
	}
	got, err := fileDigest(path)
	if err != nil {
		return 0, err
	}
	if st.Mode().Perm() == 0755 && got == want {
		return coreCurrent, nil
	}
	return coreDifferent, nil
}

func ensureCore(ctx context.Context, source string, app bool) error {
	want, err := verifySource(source, buildinfo.MacCoreSHA256)
	if err != nil {
		return err
	}
	state, err := installedCore(corePath, want)
	if err != nil {
		return err
	}
	if state == coreNoDir {
		if err := runInstall(ctx, app, "-d", "-o", "root", "-g", "wheel", "-m", "0755", filepath.Dir(corePath)); err != nil {
			return err
		}
		state, err = installedCore(corePath, want)
		if err != nil {
			return err
		}
		if state == coreNoDir {
			return errors.New("could not create the protected helper directory")
		}
	}
	if state == coreCurrent {
		return nil
	}
	// macOS install -S replaces the old file atomically. Running processes
	// keep their existing image until the user chooses to reconnect.
	if err = runInstall(ctx, app, "-S", "-o", "root", "-g", "wheel", "-m", "0755", source, corePath); err != nil {
		return err
	}
	state, err = installedCore(corePath, want)
	if err != nil {
		return err
	}
	if state != coreCurrent {
		return errors.New("could not verify the installed core against this release")
	}
	return nil
}

const coreHelp = "continuity core status   Check the protected Mac core without changing it\n" +
	"continuity core update   Install this release’s core for the next connection\n" +
	"Both commands work locally. They leave the VPS, VPN session and profiles alone.\n"

// Core maintains Celare's local helper independently of a gateway pairing.
func Core(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 || len(args) == 1 && (args[0] == "--help" || args[0] == "-h" || args[0] == "help") {
		fmt.Fprint(out, coreHelp)
		return nil
	}
	if len(args) != 1 || (args[0] != "status" && args[0] != "update") {
		return errors.New("use continuity core status or continuity core update")
	}
	if runtime.GOOS != "darwin" {
		return errors.New("run continuity core on the Mac using Celare")
	}
	if args[0] == "update" && os.Geteuid() == 0 {
		return errors.New("run continuity core update as your normal Mac user")
	}
	if err := checkRelease(); err != nil {
		return err
	}
	source, err := locateCore(ctx)
	if err != nil {
		return err
	}
	if args[0] == "update" {
		if err = ensureCore(ctx, source, false); err != nil {
			return err
		}
		fmt.Fprintf(out, "Core %s verified. Celare will use it for the next Continuity connection.\n", buildinfo.Version)
		return nil
	}
	want, err := verifySource(source, buildinfo.MacCoreSHA256)
	if err != nil {
		return err
	}
	state, err := installedCore(corePath, want)
	if err != nil {
		return err
	}
	switch state {
	case coreCurrent:
		fmt.Fprintf(out, "The installed core matches Continuity %s.\n", buildinfo.Version)
	case coreDifferent:
		fmt.Fprintf(out, "The installed core differs from Continuity %s. Run continuity core update to install this release.\n", buildinfo.Version)
	default:
		fmt.Fprintf(out, "No protected core installed. Run continuity core update to install %s.\n", buildinfo.Version)
	}
	return nil
}
