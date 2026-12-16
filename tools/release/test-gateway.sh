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
    X64/x86_64) arch=amd64; all_ports=false; previous=0.2.1 ;;
    ARM64/aarch64) arch=arm64; all_ports=true; previous=0.2.2 ;;
    *) fail 'unsupported runner architecture' ;;
esac

cd -- "$(dirname -- "$0")/../.."
root=$PWD
service=continuity-gateway.service
parent=
home=
unit=/etc/systemd/system/$service
enabled=/etc/systemd/system/multi-user.target.wants/$service
ipv4=192.0.2.241
ipv6=2001:db8::241
ip=$ipv4
alternate=
port=18443
alias_added=false
alias6_added=false
install_started=false
work=$(mktemp -d "$RUNNER_TEMP/continuity-test.XXXXXXXX")
remove_gateway() {
    local status=0
    if [[ -e $unit ]] || systemctl is-active --quiet "$service"; then
        sudo -n systemctl stop "$service" || status=1
    fi
    sudo -n rm -f -- "$enabled" "$unit" || status=1
    sudo -n rm -rf -- "$home" || status=1
    sudo -n systemctl daemon-reload || status=1
    return "$status"
}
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
        remove_gateway || status=1
    fi
    if [[ -n $parent ]]; then
        sudo -n rmdir -- "$parent" || status=1
    fi
    if $alias6_added; then
        sudo -n ip -6 address del "$ipv6/128" dev lo || status=1
    fi
    if $alias_added; then
        sudo -n ip address del "$ipv4/32" dev lo || status=1
    fi
    rm -rf -- "$work" || status=1
    exit "$status"
}
trap cleanup EXIT
trap 'echo "Gateway check failed at line $LINENO" >&2' ERR
trap 'exit 1' INT TERM HUP

# All modules were cached by CI. No downloads and no external SSH calls.
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local
# Build two different gateway executables from this checkout. Only the
# synthetic source version's pins change in the temporary installer.
target=$(sed -n "s/^target_release = '\([0-9.]*\)'$/\1/p" internal/setup/remote.sh)
[[ $target =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $target != "$previous" ]] || fail 'review the target release'
case "$target" in 0.2.[123]) fail 'dual-stack pairing needs a 0.2.4 or newer target' ;; esac
for version in "$previous" "$target"; do
    CGO_ENABLED=0 go build -trimpath -buildvcs=false \
        -ldflags="-s -w -X github.com/Mergemat/continuity/internal/buildinfo.Version=$version" \
        -o "$work/$version/continuity" ./cmd/continuity
done
go build -trimpath -buildvcs=false -o "$work/probe" ./tools/release/test-gateway.go
cd "$work"
"$previous/continuity" keygen -id device >/dev/null
"$previous/continuity" keygen -id other >/dev/null
# This candidate stays up under DynamicUser but never binds either socket.
# It must pass both digest checks and fail the *post-restart* health check.
printf '%s\n' 'package main' 'import "time"' 'func main() { time.Sleep(2 * time.Minute) }' > broken.go
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o broken/continuity broken.go

printf -v zero '%064d' 0
gateway_pin=
fixture() {
    version=$1
    archive=continuity-$version-linux-$arch.tar.gz
    tar --format=ustar --owner=0 --group=0 --numeric-owner --mtime=@0 --mode=0755 \
        -C "$2" -cf - continuity | gzip -n > "$archive"
    digest=$(sha256sum "$archive" | cut -d ' ' -f1)
    executable=$(sha256sum "$2/continuity" | cut -d ' ' -f1)
    sha_amd64=$zero
    sha_arm64=$zero
    bin_amd64=$zero
    bin_arm64=$zero
    if [[ $arch == amd64 ]]; then
        sha_amd64=$digest
        bin_amd64=$executable
    else
        sha_arm64=$digest
        bin_arm64=$executable
    fi
}
fixture "$previous" "$previous"
previous_digest=$digest
previous_executable=$executable

# The hosted image allows runner writes under /opt. Keep the ownership
# checks intact and isolate this install under a private root-owned parent.
parent=$(sudo -n mktemp -d /var/lib/continuity-ci.XXXXXXXX)
[[ $parent =~ ^/var/lib/continuity-ci\.[[:alnum:]]{8}$ ]] || fail 'invalid test root'
sudo -n chmod 0755 "$parent"
home=$parent/continuity-gateway

# Use the local archive, keeping production checksum and extraction checks.
python3 -I - "$root/internal/setup/remote.sh" "$home" "$arch" "$previous" "$target" "$digest" "$executable" > installer.sh <<'PY'
from pathlib import Path
import re
import sys

path, home, arch, previous, target, digest, executable = sys.argv[1:]
source = Path(path).read_text()
if source.count("/opt/continuity-gateway") != 1:
    raise SystemExit("review the installer's destination before testing")
source = source.replace("/opt/continuity-gateway", home)
# Override exactly one entry in the in-memory source catalog. Keep candidate
# checksum verification, ownership checks and the transaction unchanged.
marker = "if __name__ == '__main__':"
if source.count(marker) != 1 or not all(re.fullmatch('[0-9a-f]{64}', h) for h in (digest, executable)):
    raise SystemExit("review fixture pin injection")
pins = f"compatible[{target!r}][{previous!r}][{arch!r}] = ({digest!r}, {executable!r})"
source = source.replace(marker, pins + "\n" + marker)
names = [f"continuity-{v}-linux-{arch}.tar.gz" for v in (previous, target)]
opener = 'with urllib.request.urlopen(url, timeout=45) as response:'
if source.count(opener) != 1 or source.count('urlopen') != 1:
    raise SystemExit("review the installer's download path before testing")
local = f"""class LocalArchive(io.BytesIO):
        def geturl(self):
            return url
    require(name in {names!r}, 'Wrong archive selected.')
    with LocalArchive(Path(name).read_bytes()) as response:"""
print(source.replace(opener, local), end='')
PY

# Same inputs as internal/setup/ssh.go. Only public certificates enter
# the installer. Both simulated SSH destinations are aliases on lo.
provision() {
    local cert address=
    if [[ -n $gateway_pin || -n $alternate ]]; then address=$ip; fi
    cert=$(base64 -w 0 "$1")
    {
        printf "version='%s'\nsha_amd64='%s'\nsha_arm64='%s'\n" "$version" "$sha_amd64" "$sha_arm64"
        printf "bin_amd64='%s'\nbin_arm64='%s'\ngateway_pin='%s'\n" "$bin_amd64" "$bin_arm64" "$gateway_pin"
        printf "port='%s'\naddress='%s'\ndevice_cert='%s'\ndevice='mac-1234567890abcdef'\n" "$port" "$address" "$cert"
        printf "alternate='%s'\n" "$alternate"
        printf "all_ports='%s'\nupgrade_gateway='%s'\n" "$all_ports" "${2:-false}"
        printf "client_time='%s'\n" "$(date +%s)"
        printf "export SSH_CONNECTION='192.0.2.1 49152 %s 22'\n" "$ip"
        cat installer.sh
    } | sudo -n /bin/sh -s
}

# Never take over existing system state, even on a hosted worker.
require_fresh() {
    local path load
    for path in "$home" "$unit" "$unit.d" "$enabled"; do
        [[ ! -e $path && ! -L $path ]] || fail "existing path $path"
    done
    load=$(systemctl show -p LoadState --value "$service" || test "$?" = 4)
    [[ $load == not-found ]] || fail 'the service already exists'
}

# Compare immutable files across all restarts without printing any secrets.
unchanged() {
    sudo -n sha256sum "$unit" "$home/state/"{gateway.key,gateway.pem,device.pem,server.json} | sha256sum
}

install_fresh() {
    local ready advertised bound public extra
    gateway_pin=
    install_started=true
    provision device.pem > first.receipt
    read -r ready advertised bound public extra < first.receipt
    [[ $ready == CONTINUITY_READY && $advertised == "$ip" && $bound == "$port" && -z $extra ]]
    printf '%s' "$public" | base64 -d > gateway.pem
    gateway_pin=$({ printf '%s\n' "$ip"; cat gateway.pem; } | sha256sum | cut -d ' ' -f1)
    original=$(unchanged)
    old_manifest=$(sudo -n sha256sum "$home/state/managed.json")
}

verify_gateway() {
    local expected=$1 expected_archive=$2 expected_binary=$3 name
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
    local v6= listeners='expected exactly one TCP and one UDP listener on the loopback alias'
    if [[ -n $alternate ]]; then
        v6="[$ipv6]:$port"
        listeners='expected exactly one TCP and one UDP listener on each loopback alias'
    fi
    sudo -n ss -H -lnptu | awk -v pid="$pid" -v v4="$ipv4:$port" -v v6="$v6" '
        index($0, "pid=" pid ",") {
            if ($5 != v4 && $5 != v6) wrong = 1
            seen[$1,$5]++
        }
        END { exit (wrong || seen["tcp",v4] != 1 || seen["udp",v4] != 1 ||
                    (v6 != "" && (seen["tcp",v6] != 1 || seen["udp",v6] != 1))) }
    ' || fail "$listeners"
    [[ $(unchanged) == "$original" && $(readlink "$enabled") == "$unit" ]] || fail 'service or pairing changed'
    [[ $(sudo -n stat -c '%u:%a' "$home/state/gateway.key") == 0:600 ]]
    sudo -n test "$home/continuity" -ef "/proc/$pid/exe"
    sudo -n cmp -s "$home/continuity" "$expected/continuity"
    sudo -n cmp -s "$home/state/device.pem" device.pem
    sudo -n cmp -s "$home/state/gateway.pem" gateway.pem
    for name in gateway.key gateway.pem device.pem server.json; do
        sudo -n cmp -s "$home/state/$name" "/proc/$pid/cwd/$name" || fail "missing systemd credential $name"
    done
    sudo -n python3 -I - "$home/state" "$expected" "$expected_archive" "$expected_binary" "$ip" "$alternate" <<'PY'
from pathlib import Path
import json
import sys

folder, version, archive, executable, primary, alternate = sys.argv[1:]
state = Path(folder)
manifest = json.loads((state / "managed.json").read_bytes())
if (manifest["version"], manifest["archive"], manifest["hashes"]["continuity"]) != (version, archive, executable):
    raise SystemExit("release pins differ from the installed executable")
if manifest["address"] != primary or manifest.get("alternate") != (alternate or None):
    raise SystemExit("stored gateway addresses differ from the requested pair")
if any(state.glob(".upgrade-*")):
    raise SystemExit("upgrade left an outstanding recovery record")
PY
    # Both H2 and H3 must grant exactly the original device's port policy.
    ./probe "$work" "$ip" "$all_ports" "$port"
    if [[ -n $alternate ]]; then ./probe "$work" "$alternate" "$all_ports" "$port"; fi
}

require_fresh
addresses=$(ip -o -4 address show to "$ip/32")
[[ -z $addresses ]] || fail 'the test address is in use'
sudo -n ip address add "$ip/32" dev lo scope host
alias_added=true
install_fresh

# Same-version retry and the next client's normal retry cannot restart the
# old service. Remove each archive first to make unexpected downloads fail.
verify_gateway "$previous" "$previous_digest" "$previous_executable"
old_pid=$pid
rm -- "$archive"
provision device.pem > second.receipt
cmp -s first.receipt second.receipt
if provision other.pem > rejected.receipt 2> rejected.log; then
    fail 'a different device replaced the original pairing'
fi
[[ ! -s rejected.receipt ]] && grep -q 'another device' rejected.log || fail 'unexpected device rejection'
fixture "$target" "$target"
[[ $executable != "$previous_executable" ]] || fail 'identical gateway fixtures'
rm -- "$archive"
provision device.pem > compatible.receipt
cmp -s first.receipt compatible.receipt
[[ $(systemctl show -p MainPID --value "$service") == "$old_pid" ]] || fail 'normal retry restarted the service'
[[ $(sudo -n sha256sum "$home/state/managed.json") == "$old_manifest" ]] || fail 'normal retry rewrote state'

# Force a real restart and validate rollback before attempting the good build.
fixture "$target" broken
if provision device.pem true > broken.receipt 2> broken.log; then
    fail 'candidate without listeners succeeded'
fi
[[ ! -s broken.receipt ]] && grep -q 'did not acquire both gateway listeners' broken.log ||
    { cat broken.log >&2; fail 'unexpected failure before the health check'; }
verify_gateway "$previous" "$previous_digest" "$previous_executable"
[[ $pid != "$old_pid" && $(sudo -n sha256sum "$home/state/managed.json") == "$old_manifest" ]] ||
    fail 'the original gateway or manifest was not restored'

restored_pid=$pid
fixture "$target" "$target"
provision device.pem true > upgraded.receipt
cmp -s first.receipt upgraded.receipt
verify_gateway "$target" "$digest" "$executable"
[[ $pid != "$restored_pid" ]] || fail 'the new gateway was not started'
upgraded_pid=$pid
rm -- "$archive"
provision device.pem true > retry.receipt
cmp -s first.receipt retry.receipt
verify_gateway "$target" "$digest" "$executable"
[[ $pid == "$upgraded_pid" ]] || fail 'upgrade retry restarted the service'
printf '%s\n' 'Gateway provision, pinned retries, rollback, upgrade and both transports passed.'

# Dual-stack pairing is new. Start fresh at the target release, never
# transform or upgrade a single-address installation to create a pair.
remove_gateway
install_started=false
# The standalone gateway may still have TCP connections in TIME_WAIT.
# Give the new pair a fresh port and keep the normal bind checks intact.
port=18444
require_fresh
addresses=$(ip -o -6 address show to "$ipv6/128")
[[ -z $addresses ]] || fail 'the IPv6 test address is in use'
sudo -n ip -6 address add "$ipv6/128" dev lo nodad
alias6_added=true
alternate=$ipv6
if [[ $arch == arm64 ]]; then ip=$ipv6; alternate=$ipv4; fi
fixture "$target" "$target"
install_fresh
verify_gateway "$target" "$digest" "$executable"
dual_pid=$pid
rm -- "$archive"
provision device.pem > dual.receipt
cmp -s first.receipt dual.receipt || fail 'dual-stack retry changed the receipt'
verify_gateway "$target" "$digest" "$executable"
[[ $pid == "$dual_pid" && $(sudo -n sha256sum "$home/state/managed.json") == "$old_manifest" ]] ||
    fail 'dual-stack retry restarted the service or changed the manifest'
printf '%s\n' 'Fresh dual-stack gateway, pinned retry and both transports on both addresses passed.'
