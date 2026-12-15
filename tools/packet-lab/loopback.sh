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
        if [ "${CONTINUITY_LAB_GATEWAY_STATS:-}" = 1 ]; then
            grep '^{"gatewayUDP":true,' "$tmp/lab.log" || true
        fi
    fi
    rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

go build -o "$tmp/lab" ./tools/packet-lab
dist/continuity keygen -id "$tmp/client" >/dev/null
port=${LAB_PORT:-48723}
set --
alt="[::1]:$port"
timeout=90s
case "${CONTINUITY_LAB_RECOVERY:-}" in
    repeat) set -- -repeat-frames; alt= ;;
    repeat-wan) set -- -repeat-frames; alt=; timeout=180s ;;
    soak) timeout=360s ;;
    throughput|upload-path|upload|upload-batch|udp|udp-check|udp-repair|udp-stream|udp-retry) ;;
    "") ;;
    *) set -- -partial-frame ;;
esac
case "${CONTINUITY_LAB_GATEWAY_STATS:-}" in
    ""|0) ;;
    1) set -- "$@" -udp-stats ;;
    *) echo "CONTINUITY_LAB_GATEWAY_STATS must be 0 or 1" >&2; exit 2 ;;
esac
"$tmp/lab" "$@" -stream-carrier "${CONTINUITY_LAB_CARRIER:-}" -listen "127.0.0.1:$port" -alternate "$alt" \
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
    "alternate_remote": "$alt",
    "interface": "lo0",
    "extended_ports": true,
    "udp": true,
    "stats": true
}
JSON
if [ "${CONTINUITY_LAB_RECOVERY:-}" = upload-path ]; then
    CONTINUITY_UPLOAD_LAB="$tmp/profile.json" go test -v -count=1 -timeout=480s -run '^TestLabUpload$' ./internal/link
    exit
fi
if [ "${CONTINUITY_LAB_RECOVERY:-}" = throughput ]; then
    CONTINUITY_THROUGHPUT_LAB="$tmp/profile.json" go test -v -count=1 -timeout=420s -run '^TestLabThroughput$' ./internal/link
    exit
fi
CONTINUITY_CORE_BINARY="${CONTINUITY_CORE_BINARY:-$PWD/dist/continuity-core}" \
CONTINUITY_PACKET_LAB="$tmp/profile.json" CONTINUITY_LAB_TRANSFER=1 \
go test -v -count=1 -timeout="$timeout" -run '^TestLabRoute$' ./cmd/continuity-core
