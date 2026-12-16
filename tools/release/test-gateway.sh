#!/usr/bin/env bash
# Disposable GitHub-hosted VMs only. The workflow passes runner.environment.
set -euo pipefail
umask 077
fail() { printf 'Gateway smoke test: %s\n' "$*" >&2; exit 1; }
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted &&
   ${RUNNER_OS:-} == Linux && ${RUNNER_TEMP:-} == /* && -d $RUNNER_TEMP &&
   $EUID != 0 && $(uname -s) == Linux && $(cat /proc/1/comm) == systemd ]] ||
    fail 'requires an unprivileged user on a disposable GitHub-hosted Linux runner'
source /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 ]] || fail 'expected Ubuntu 24.04'
# Exercise both supported destination policies across the runner matrix.
case "${RUNNER_ARCH:-}/$(uname -m)" in
    X64/x86_64) arch=amd64; all_ports=false ;;
    ARM64/aarch64) arch=arm64; all_ports=true ;;
    *) fail 'unsupported runner architecture' ;;
esac

cd -- "$(dirname -- "$0")/../.."
root=$PWD
service=continuity-gateway.service
parent=
home=
unit=/etc/systemd/system/$service
enabled=/etc/systemd/system/multi-user.target.wants/$service
ip=192.0.2.241
port=18443
alias_added=false
install_started=false
work=$(mktemp -d "$RUNNER_TEMP/continuity-test.XXXXXXXX")
cleanup() {
    local status=$?
    trap - EXIT
    trap '' INT TERM HUP
    set +e
    cd /
    if $install_started; then
        if (( status )); then
            sudo -n journalctl --no-pager -u "$service" -n 15 >&2
        fi
        if [[ -e $unit ]] || systemctl is-active --quiet "$service"; then
            sudo -n systemctl stop "$service" || status=1
        fi
        sudo -n rm -f -- "$enabled" "$unit" || status=1
        sudo -n rm -rf -- "$home" || status=1
        sudo -n systemctl daemon-reload || status=1
    fi
    if [[ -n $parent ]]; then
        sudo -n rmdir -- "$parent" || status=1
    fi
    if $alias_added; then
        sudo -n ip address del "$ip/32" dev lo || status=1
    fi
    rm -rf -- "$work" || status=1
    exit "$status"
}
trap cleanup EXIT
trap 'echo "Gateway check failed at line $LINENO" >&2' ERR
trap 'exit 1' INT TERM HUP

# All modules were cached by CI. No downloads and no external SSH calls.
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local
make build DIST="$work"
go build -o "$work/probe" ./tools/release/test-gateway.go
cd "$work"
./continuity keygen -id device >/dev/null
./continuity keygen -id other >/dev/null
archive=continuity-0.0.0-ci-linux-$arch.tar.gz
tar -czf "$archive" continuity continuity-check
digest=$(sha256sum "$archive" | cut -d ' ' -f1)
executable=$(sha256sum continuity | cut -d ' ' -f1)
printf -v zero '%064d' 0
sha_amd64=$zero
sha_arm64=$zero
bin_amd64=$zero
bin_arm64=$zero
gateway_pin=
if [[ $arch == amd64 ]]; then
    sha_amd64=$digest
    bin_amd64=$executable
else
    sha_arm64=$digest
    bin_arm64=$executable
fi

# The hosted image allows runner writes under /opt. Keep the ownership
# checks intact and isolate this install under a private root-owned parent.
parent=$(sudo -n mktemp -d /var/lib/continuity-ci.XXXXXXXX)
[[ $parent =~ ^/var/lib/continuity-ci\.[[:alnum:]]{8}$ ]] || fail 'invalid test root'
sudo -n chmod 0755 "$parent"
home=$parent/continuity-gateway

# Use the local archive, keeping production checksum and extraction checks.
python3 -I - "$root/internal/setup/remote.sh" "$archive" "$home" > installer.sh <<'PY'
from pathlib import Path
import sys

source = Path(sys.argv[1]).read_text()
if source.count("/opt/continuity-gateway") != 1:
    raise SystemExit("review the installer's destination before testing")
source = source.replace("/opt/continuity-gateway", sys.argv[3])
opener = 'with urllib.request.urlopen(url, timeout=45) as response:'
if source.count(opener) != 1 or source.count('urlopen') != 1:
    raise SystemExit("review the installer's download path before testing")
local = f"""class LocalArchive(io.BytesIO):
        def geturl(self):
            return url
    require(name == {sys.argv[2]!r}, 'Wrong archive selected.')
    with LocalArchive(Path(name).read_bytes()) as response:"""
print(source.replace(opener, local), end='')
PY

# Same inputs as internal/setup/ssh.go. Only public certificates enter
# the installer. The simulated SSH destination is a TEST-NET /32 on lo.
provision() {
    local cert
    cert=$(base64 -w 0 "$1")
    {
        printf "version='0.0.0-ci'\nsha_amd64='%s'\nsha_arm64='%s'\n" "$sha_amd64" "$sha_arm64"
        printf "bin_amd64='%s'\nbin_arm64='%s'\ngateway_pin='%s'\n" "$bin_amd64" "$bin_arm64" "$gateway_pin"
        printf "port='%s'\naddress=''\ndevice_cert='%s'\ndevice='mac-1234567890abcdef'\n" "$port" "$cert"
        printf "all_ports='%s'\n" "$all_ports"
        printf "client_time='%s'\n" "$(date +%s)"
        printf "export SSH_CONNECTION='192.0.2.1 49152 %s 22'\n" "$ip"
        cat installer.sh
    } | sudo -n /bin/sh -s
}

# Never take over existing system state, even on a hosted worker.
for path in "$home" "$unit" "$unit.d" "$enabled"; do
    [[ ! -e $path && ! -L $path ]] || fail "existing path $path"
done
load=$(systemctl show -p LoadState --value "$service" || test "$?" = 4)
[[ $load == not-found ]] || fail 'the service already exists'
addresses=$(ip -o -4 address show to "$ip/32")
[[ -z $addresses ]] || fail 'the test address is in use'
sudo -n ip address add "$ip/32" dev lo scope host
alias_added=true
install_started=true
provision device.pem > first.receipt
systemctl is-active --quiet "$service"
systemctl is-enabled --quiet "$service"
[[ $(systemctl show -p DynamicUser --value "$service") == yes ]]
pid=$(systemctl show -p MainPID --value "$service")
[[ $pid =~ ^[1-9][0-9]*$ ]]
sudo -n awk '
    /^Uid:/ { unprivileged = ($2 != 0 && $3 != 0) }
    /^NoNewPrivs:/ { restricted = ($2 == 1) }
    /^CapEff:/ { empty = ($2 ~ /^0+$/) }
    END { exit !(unprivileged && restricted && empty) }
' "/proc/$pid/status" || fail 'unexpected service privileges'
sudo -n ss -H -lnptu | awk -v pid="$pid" -v addr="$ip:$port" '
    index($0, "pid=" pid ",") {
        if ($5 != addr) wrong = 1
        seen[$1]++
    }
    END { exit (wrong || seen["tcp"] != 1 || seen["udp"] != 1) }
' || fail 'expected exactly one TCP and one UDP listener on the loopback alias'

[[ $(sudo -n stat -c '%u:%a' "$home/state/gateway.key") == 0:600 ]]
sudo -n cmp -s "$home/continuity" continuity
sudo -n cmp -s "$home/state/device.pem" device.pem
for name in gateway.key gateway.pem device.pem server.json; do
    sudo -n cmp -s "$home/state/$name" "/proc/$pid/cwd/$name" || fail "missing systemd credential $name"
done
read -r ready advertised bound public extra < first.receipt
[[ $ready == CONTINUITY_READY && $advertised == "$ip" && $bound == "$port" && -z $extra ]]
printf '%s' "$public" | base64 -d > gateway.pem
sudo -n cmp -s "$home/state/gateway.pem" gateway.pem
./probe "$work" "$ip" "$all_ports"

# Reprovisioning must succeed without a download, key rotation or restart.
rm -- "$archive"
gateway_pin=$({ printf '%s\n' "$ip"; cat gateway.pem; } | sha256sum | cut -d ' ' -f1)
provision device.pem > second.receipt
cmp -s first.receipt second.receipt
if provision other.pem > rejected.receipt 2> rejected.log; then
    fail 'a different device replaced the original pairing'
fi
[[ ! -s rejected.receipt ]] && grep -q 'another device' rejected.log || fail 'unexpected device rejection'
[[ $(systemctl show -p MainPID --value "$service") == "$pid" ]] || fail 'the running service was replaced'
./probe "$work" "$ip" "$all_ports"
printf '%s\n' 'Gateway provision, pinned pairing and idempotent retry passed.'
