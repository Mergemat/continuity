#!/bin/sh
# Exercise a built macOS core without opening a public listener or changing routes.
set -eu
umask 077
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
pid=
cleanup() {
    if [ -n "$pid" ]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" || true
    fi
    rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

go build -o "$tmp/lab" ./tools/packet-lab
dist/continuity keygen -id "$tmp/client" >/dev/null
port=${LAB_PORT:-48723}
set --
if [ -n "${CONTINUITY_LAB_RECOVERY:-}" ]; then set -- -partial-frame; fi
"$tmp/lab" "$@" -listen "127.0.0.1:$port" -alternate "[::1]:$port" \
    -peer "$tmp/client.pem" -id "$tmp/server" >"$tmp/lab.log" 2>&1 &
pid=$!
for i in 1 2 3 4 5 6 7 8 9 10; do
    sleep 0.2
    if ! kill -0 "$pid" 2>/dev/null; then
        cat "$tmp/lab.log" >&2
        exit 1
    fi
    if [ -s "$tmp/server.pem" ]; then break; fi
done
test -s "$tmp/server.pem"
cat >"$tmp/profile.json" <<JSON
{
    "identity": "$tmp/client",
    "server_certificate": "$tmp/server.pem",
    "remote": "127.0.0.1:$port",
    "alternate_remote": "[::1]:$port",
    "interface": "lo0",
    "extended_ports": true,
    "udp": true,
    "stats": true
}
JSON
CONTINUITY_CORE_BINARY="${CONTINUITY_CORE_BINARY:-$PWD/dist/continuity-core}" \
CONTINUITY_PACKET_LAB="$tmp/profile.json" CONTINUITY_LAB_TRANSFER=1 \
go test -v -count=1 -timeout=90s -run '^TestLabRoute$' ./cmd/continuity-core
