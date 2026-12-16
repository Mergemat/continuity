#!/bin/sh
# Run with make release VERSION=0.1.0 [DIST=dist] on macOS.
set -eu
umask 077
export LC_ALL=C TZ=UTC COPYFILE_DISABLE=1
unset CDPATH
cd -P "$(dirname "$0")/../.."
root=$PWD

fail() {
    echo "release: $*" >&2
    exit 1
}

version=${VERSION-}
case $version in
    ''|*[!a-zA-Z0-9.-]*) fail 'missing or unsafe VERSION' ;;
esac
[ "${#version}" -le 128 ] &&
    printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9]+([.-][a-zA-Z0-9]+)*)?$' ||
    fail 'expected VERSION=0.1.0 or VERSION=0.1.0-rc.1'
[ "$(uname -s)" = Darwin ] || fail 'macOS signing tools are required'
commit=$(git rev-parse --verify HEAD)
# Stable releases must be usable for both a fresh install and an upgrade.
# Check the committed sources before spending time building four targets.
case $version in
    *-*) ;; # CI and prerelease archives are never upgrade targets.
    *)
        notes="docs/releases/v$version.md"
        git show "$commit:$notes" 2>/dev/null | grep -q '[^[:space:]]' ||
            fail "missing release notes in HEAD: $notes"
        git show "$commit:internal/setup/upgrade.go" | grep -Fxq "const upgradeRelease = \"$version\"" ||
            fail 'review the paired gateway upgrade version in internal/setup/upgrade.go'
        git show "$commit:internal/setup/remote.sh" | grep -Fxq "target_release = '$version'" ||
            fail 'review the remote upgrade table in internal/setup/remote.sh'
        ;;
esac
for file in LICENSE THIRD_PARTY_NOTICES; do
    [ -f "$file" ] && [ ! -L "$file" ] || fail "expected a regular file: $file"
done

dist=${DIST-dist}
while [ "${dist%/}" != "$dist" ]; do dist=${dist%/}; done
case $dist in
    ''|.|..|*/.|*/..) fail 'DIST must name an output directory' ;;
    /*) ;;
    *) dist=$PWD/$dist ;;
esac
[ ! -L "$dist" ] || fail 'DIST cannot be a symbolic link'
mkdir -p "$dist"

# Check all final names before replacing any files. Never move into a directory
# or follow an existing link, even if the destination contains old builds.
set -- "continuity-$version-macos-universal.tar.gz" \
       "continuity-$version-linux-amd64.tar.gz" \
       "continuity-$version-linux-arm64.tar.gz"
for file in "$@" checksums.txt; do
    if [ -L "$dist/$file" ] || { [ -e "$dist/$file" ] && [ ! -f "$dist/$file" ]; }; then
        fail "unsafe output path: $file"
    fi
done

work=$(mktemp -d "$dist/.release.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
info=github.com/Mergemat/continuity/internal/buildinfo
flags="-s -w -X $info.Version=$version -X $info.Commit=$commit"
"${MAKE:-make}" DIST="$work" linux GO_LDFLAGS="$flags"
cd "$work"

# Keep only the named executables. Normalizing the ustar headers and gzip
# timestamp keeps the archive independent of the build directory and owner.
package() (
    archive=$1
    cd "$2"
    shift 2
    chmod 755 "$@"
    printf 'version=%s\ncommit=%s\n' "$version" "$commit" > VERSION
    cp "$root/LICENSE" "$root/THIRD_PARTY_NOTICES" .
    set -- "$@" VERSION LICENSE THIRD_PARTY_NOTICES
    shasum -a 256 "$@" > SHA256SUMS
    chmod 644 VERSION LICENSE THIRD_PARTY_NOTICES SHA256SUMS
    touch -t 197001010000.00 "$@" SHA256SUMS
    tar --format=ustar --uid 0 --gid 0 --uname root --gname root \
        -cf "../${archive%.gz}" "$@" SHA256SUMS
    gzip -n "../${archive%.gz}"
)

for arch in amd64 arm64; do
    mkdir "linux-$arch"
    for bin in continuity continuity-check; do
        mv "$bin-linux-$arch" "linux-$arch/$bin"
    done
done
package "$2" linux-amd64 continuity continuity-check
package "$3" linux-arm64 continuity continuity-check
# Pin both the archive and the exact executable staged inside it. A retry
# can verify the installed executable even after the archive is gone.
digest() {
    sum=$(shasum -a 256 "$1") || fail "cannot checksum $1"
    printf '%s' "${sum%% *}"
}
amd64=$(digest "$2")
arm64=$(digest "$3")
amd64_bin=$(digest linux-amd64/continuity)
arm64_bin=$(digest linux-arm64/continuity)
flags="$flags -X $info.LinuxAMD64SHA256=$amd64 -X $info.LinuxARM64SHA256=$arm64"
(cd "$root" && "${MAKE:-make}" DIST="$work" macos \
    GO_LDFLAGS="$flags -X $info.LinuxAMD64BinarySHA256=$amd64_bin -X $info.LinuxARM64BinarySHA256=$arm64_bin")
package "$1" macos-universal continuity continuity-check continuity-core
shasum -a 256 "$@" > checksums.txt
chmod 644 "$@" checksums.txt
for file in "$@" checksums.txt; do
    mv -fh "$file" "$dist/$file"
done
