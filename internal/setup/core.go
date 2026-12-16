package setup

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	info, err := os.Lstat(core)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return "", errors.New("keep continuity-core beside continuity in the extracted macOS release")
	}
	check, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if exec.CommandContext(check, "/usr/bin/codesign", "--verify", "--strict", "--all-architectures", core).Run() != nil {
		return "", errors.New("the Mac core signature is invalid. Download a fresh Continuity release")
	}
	result, err := exec.CommandContext(check, core, "--version").Output()
	expected := fmt.Sprintf("continuity-core %s (%s)", buildinfo.Version, buildinfo.Commit)
	if err != nil || strings.TrimSpace(string(result)) != expected {
		return "", errors.New("this core and the CLI are from different builds. Use both files from the same archive")
	}
	return core, nil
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

func ensureCore(ctx context.Context, source string, app bool) error {
	parent := filepath.Dir(corePath)
	for _, path := range []string{filepath.Dir(parent), parent} {
		st, err := os.Lstat(path)
		if path == parent && errors.Is(err, os.ErrNotExist) {
			if err = runInstall(ctx, app, "-d", "-o", "root", "-g", "wheel", "-m", "0755", parent); err != nil {
				return err
			}
			st, err = os.Lstat(path)
		}
		if err != nil || !st.IsDir() || !safeRootFile(st) {
			return errors.New("Celare needs a protected /Library/PrivilegedHelperTools directory. Verify its ownership and permissions")
		}
	}
	want, err := fileDigest(source)
	if err != nil {
		return err
	}
	st, err := os.Lstat(corePath)
	if err == nil {
		if !st.Mode().IsRegular() || !safeRootFile(st) {
			return errors.New("refusing to replace an untrusted continuity-core installation")
		}
		if st.Mode().Perm() == 0755 && matchesCore(corePath, want) {
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// macOS install -S replaces the old file atomically. Running processes
	// keep their existing image until the user chooses to reconnect.
	if err = runInstall(ctx, app, "-S", "-o", "root", "-g", "wheel", "-m", "0755", source, corePath); err != nil {
		return err
	}
	st, err = os.Lstat(corePath)
	if err != nil || !st.Mode().IsRegular() || !safeRootFile(st) || st.Mode().Perm() != 0755 {
		return errors.New("could not verify installed core permissions")
	}
	if !matchesCore(corePath, want) {
		return errors.New("the installed core checksum is different from the release")
	}
	return nil
}
