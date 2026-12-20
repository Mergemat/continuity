#!/bin/sh
# Verify a local release on the macOS packaging host.
set -eu
export LC_ALL=C
test "$#" = 2 || { echo "usage: verify.sh VERSION DIST" >&2; exit 2; }
version=$1
dist=$(cd "$2" && pwd)
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
commit=$(git rev-parse HEAD)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM

for target in macos-universal linux-amd64 linux-arm64; do
    archive="continuity-$version-$target.tar.gz"
    (cd "$dist" && shasum -a 256 "$archive") >> "$work/expected"
done
cmp "$work/expected" "$dist/checksums.txt"
for target in macos-universal linux-amd64 linux-arm64; do
    archive="$dist/continuity-$version-$target.tar.gz"
    dir="$work/$target"
    mkdir -p "$dir"
    set -- continuity continuity-check
    if [ "$target" = macos-universal ]; then set -- "$@" continuity-core; fi
    tar -tzf "$archive" > "$work/files"
    printf '%s\n' "$@" VERSION LICENSE THIRD_PARTY_NOTICES SHA256SUMS | cmp - "$work/files"
    tar -xzf "$archive" -C "$dir"
    (
        cd "$dir"
        for file in "$@" VERSION LICENSE THIRD_PARTY_NOTICES SHA256SUMS; do
            test -f "$file" && test ! -L "$file" || exit 1
        done
        shasum -a 256 "$@" VERSION LICENSE THIRD_PARTY_NOTICES | cmp - SHA256SUMS
        printf 'version=%s\ncommit=%s\n' "$version" "$commit" | cmp - VERSION
        cmp LICENSE "$root/LICENSE"
        cmp THIRD_PARTY_NOTICES "$root/THIRD_PARTY_NOTICES"
        for bin do
            test -x "$bin"
            if [ "$target" = macos-universal ]; then
                codesign --verify --strict --all-architectures "$bin"
                case "$(lipo -archs "$bin")" in "arm64 x86_64"|"x86_64 arm64") ;; *) exit 1 ;; esac
                test "$("./$bin" --version)" = "$bin $version ($commit)"
            else
                go version -m "./$bin" > "$work/buildinfo"
                grep -Fq 'GOOS=linux' "$work/buildinfo"
                grep -Fq "GOARCH=${target#linux-}" "$work/buildinfo"
                grep -Fq 'CGO_ENABLED=0' "$work/buildinfo"
            fi
        done
    )
    echo "Verified $target"
done
# A Mac on either architecture must fetch the same verified Linux release.
cli="$work/macos-universal/continuity"
"$cli" setup --dry-run root@192.0.2.10 | grep -Fq 'No files changed'
"$cli" setup root@192.0.2.10 --dry-run --all-ports | grep -Fq 'All public'
"$cli" core --help | grep -Fq 'core status'
core_pin=$(shasum -a 256 "$work/macos-universal/continuity-core" | awk '{print $1}')
test "${#core_pin}" -eq 64
for cpu in arm64 x86_64; do
    lipo "$cli" -thin "$cpu" -output "$work/cli-$cpu"
    grep -aFq "$core_pin" "$work/cli-$cpu"
    for linux in amd64 arm64; do
        archive="continuity-$version-linux-$linux.tar.gz"
        pin=$(awk -v f="$archive" '$2 == f {print $1}' "$work/expected")
        test "${#pin}" -eq 64
        grep -aFq "$pin" "$work/cli-$cpu"
        binary=$(shasum -a 256 "$work/linux-$linux/continuity" | awk '{print $1}')
        test "${#binary}" -eq 64
        grep -aFq "$binary" "$work/cli-$cpu"
    done
done
CONTINUITY_CORE_BINARY="$work/macos-universal/continuity-core" \
    go test -count=1 -timeout=150s -run '^Test(Extended|Failover|Session|ExtendedSession)?PacketProcess$' ./cmd/continuity-core
