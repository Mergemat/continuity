#!/bin/bash
# Build the gateway once per architecture. Pin exactly those binaries and
# the signed core in the Mac setup command. No downloads during pairing.
set -euo pipefail
export CGO_ENABLED=0 COPYFILE_DISABLE=1 LC_ALL=C
version=$1
commit=$(git rev-parse HEAD)
out=$2
mkdir -p "$out"
out=$(cd "$out" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mac="$tmp/macos-universal"
mkdir "$mac"
pkg=github.com/Mergemat/continuity/internal/buildinfo
flags="-s -w -X $pkg.Version=$version -X $pkg.Commit=$commit"

digest() { shasum -a 256 "$1" | cut -d' ' -f1; }
universal() {
    for arch in arm64 amd64; do
        GOOS=darwin GOARCH=$arch go build -buildvcs=false -trimpath -ldflags "$flags" -o "$tmp/$arch" "./cmd/$1"
    done
    lipo -create "$tmp/arm64" "$tmp/amd64" -output "$mac/$2"
    codesign --force --sign - --timestamp=none "$mac/$2"
    codesign --verify --strict --all-architectures "$mac/$2"
    lipo "$mac/$2" -verify_arch arm64
    lipo "$mac/$2" -verify_arch x86_64
}
package() {
    local target=$1
    shift
    cp LICENSE THIRD_PARTY_NOTICES "$tmp/$target/"
    (
        cd "$tmp/$target"
        printf 'version=%s\ncommit=%s\n' "$version" "$commit" > VERSION
        shasum -a 256 "$@" VERSION LICENSE THIRD_PARTY_NOTICES > SHA256SUMS
        tar -czf "$out/continuity-$version-$target.tar.gz" "$@" VERSION LICENSE THIRD_PARTY_NOTICES SHA256SUMS
    )
}
for arch in amd64 arm64; do
    GOOS=linux GOARCH=$arch go build -buildvcs=false -trimpath -ldflags "$flags" -o "$tmp/linux-$arch/continuity" ./cmd/continuity
    cp "$tmp/linux-$arch/continuity" "$tmp/continuity-$arch"
    package "linux-$arch" continuity
done
tar -czf "$mac/continuity-gateways.tar.gz" -C "$tmp" continuity-amd64 continuity-arm64
universal continuity-core continuity-flow-core
flags+=" -X $pkg.MacCoreSHA256=$(digest "$mac/continuity-flow-core")"
flags+=" -X $pkg.GatewaysSHA256=$(digest "$mac/continuity-gateways.tar.gz")"
universal continuity continuity
package macos-universal continuity continuity-flow-core continuity-gateways.tar.gz
cd "$out"
shasum -a 256 continuity-"$version"-*.tar.gz > checksums.txt
shasum -a 256 -c checksums.txt
