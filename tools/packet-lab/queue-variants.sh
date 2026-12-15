#!/bin/sh
# Build the macOS cores for QUEUES.md without editing the checkout.
set -eu
umask 077
if [ "$#" -ne 1 ] || [ -z "$1" ]; then
    echo "usage: sh tools/packet-lab/queue-variants.sh NEW_DIRECTORY" >&2
    exit 2
fi
if [ "$(uname -s)" != Darwin ]; then
    echo "macOS is required for this build" >&2
    exit 1
fi
case $1 in
    /*) out=$1 ;;
    *) out=$PWD/$1 ;;
esac
CDPATH= cd -P "$(dirname "$0")/../.."
mkdir -m 700 "$out"
tmp=$(mktemp -d "$out/.build.XXXXXXXX")
trap 'rm -rf -- "$tmp"; rmdir "$out" 2>/dev/null || true' EXIT
trap 'exit 1' HUP INT TERM

python3 - "$tmp" <<'PY'
import json
import sys
from pathlib import Path

tmp = Path(sys.argv[1]).resolve()
source = Path("internal/packet/stack.go").resolve()
text = source.read_text()
udp = text.partition("func (f *flows) udp(")[2].partition("\n}")[0]
hook = """	ep, err := r.CreateEndpoint(&q)
	if err != nil {
		f.release()
		return false
	}
"""
if text.count(hook) != 1 or hook + "\tgo func() {" not in udp or "SetReceiveBufferSize(" in udp:
    sys.exit("UDP endpoint changed, review the queue overlays before building")
for mode, kib in [("short", 64), ("wide", 512)]:
    overlay = tmp / (mode + ".go")
    setting = f"\tep.SocketOptions().SetReceiveBufferSize({kib}<<10, true)\n"
    overlay.write_text(text.replace(hook, hook + setting))
    manifest = {"Replace": {str(source): str(overlay)}}
    (tmp / (mode + ".json")).write_text(json.dumps(manifest))
PY

build_queue_variant() {
    binary="$tmp/continuity-core-$1"
    shift
    CGO_ENABLED=0 GOOS=darwin "${GO:-go}" build -trimpath -buildvcs=false \
        -mod=readonly -ldflags="-s -w" "$@" -o "$binary" ./cmd/continuity-core
    codesign --force --sign - --timestamp=none "$binary"
    codesign --verify --strict "$binary"
}
build_queue_variant stock
build_queue_variant short -overlay="$tmp/short.json"
build_queue_variant wide -overlay="$tmp/wide.json"
mv "$tmp"/continuity-core-* "$out/"
