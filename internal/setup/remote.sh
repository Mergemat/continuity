# Embedded after the setup command's quoted arguments, sent to sh -s over SSH.
set -eu
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
command -v python3 >/dev/null || { echo 'Continuity needs Python 3.8+ on the VPS.' >&2; exit 1; }
exec python3 -I - "$version" "$sha_amd64" "$sha_arm64" "$bin_amd64" "$bin_arm64" \
    "$port" "$address" "$device_cert" "$device" "${all_ports:-false}" "$client_time" "$gateway_pin" "${upgrade_gateway:-false}" "${alternate:-}" <<'PY'
import base64
import fcntl
import grp
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tarfile
import time
import urllib.request

home = Path('/opt/continuity-gateway')
state = home / 'state'
binary = home / 'continuity'
unit = Path('/etc/systemd/system/continuity-gateway.service')
enabled = unit.parent / 'multi-user.target.wants' / unit.name
proc_root = Path('/proc')
# v0.2.1 release checksums.txt and each Linux archive's SHA256SUMS for
# continuity. These are verification pins only, never download targets.
release_021 = {
    'amd64': ('690a754b2b570e4494fd627c43c9b9fdaa0ff0325bdc422166207164afa1c931',
              '4d16825036c8f494f379b22fa571212c48620cc3b6fa5846f73e7af740aae7d7'),
    'arm64': ('2b5752362efdace94ccb42470fa97d89cd03eafff527dab7c37bf8a4d654d62f',
              'e1adb867c491273b26832c7de13e42191a268e3f56d4795de0d0fa13b510a670'),
}
release_022 = {
    'amd64': ('834fe95ee3993ebba52faf72a9be469c24ac5a9408da5a0a6218316b4158dd24',
              '49f45439de4ab7f6ac93d48bf8decda273a40a357ec82b31f6070481e9b93132'),
    'arm64': ('20e901b635eb5a1274b742ee31cc5b7d89cf9f2f7d79f335ac3d03c7ec450269',
              '5c5c0b3ad1fd9b315d1c1896c8b6225c65622af02dd8d8f17841a244de387b6d'),
}
release_023 = {
    'amd64': ('d772cc645cff85b43ec7e15f0694a899fae97bf6adc2bfa66e4ba0bae19d0875',
              '6c8f226f03213ec090214a3a53f45df3c86be0e1a1e9cc25ce1c66b7fc9136ed'),
    'arm64': ('69b42d36358d69cf20c3c93f2b6d910dda8e750b44500fa686792953f65997fe',
              'aece99b1c6d0c11ab70103dc22edebddd3214084a066ead98acb761e8bf21718'),
}
release_024 = {
    'amd64': ('3ade7d52fa357b7a80d4416ef092141b4d68a242f77eec51593b2b6cee6e694e',
              '9d5fe4d54e91056c210efdcf5d30e74152527910dddfa08b60b39fc4d0f4b026'),
    'arm64': ('d7d44c509c53a3e63a08eb2121f0ca061ecd84d2e4d73284d52ead9c25bbb2c1',
              '859dc3fbf569af511c2c680635119228c1c1207da4e580ddc62d05de70a1d80f'),
}
release_026 = {
    'amd64': ('f137d19c736c7636fbe7a6b04bf366cca4f0cb6fb83ac69b072324f3afe73d60',
              '2fb5b609974f88a9577f253c7899ed06ea88d8ed49683ebbe8255b9de785af2d'),
    'arm64': ('72fd9cb626b1ac54a4d4370810793c05170a4eb4ff364eaafe9d13db3bdb939e',
              '50f31a8eda5f44203577fb4e98bb440a0d7f61e158f72db1f7e95d67f8040f13'),
}
release_028 = {
    'amd64': ('5a3c47ae52a5702eaaa47973a9526ac777844eb13ed455112addd27eeec9391f',
              '9f48df1408913fe34ac6183658e7b60a5fff7ce24311ccfd172f07daf6b1d11f'),
    'arm64': ('f35856db32ee4ae12b8cf2e941bdc7a00463d4d9a3705ff6be31dea630756ee6',
              'd38403bd31d46ac44a7f1f11b4bc9b9842fd8b19ed126d17aea817734cf5f0f0'),
}
# Entries here share the exact unit, configuration and manifest schema.
# Never infer compatible versions from untrusted files on the server.
target_release = '0.2.9'
compatible = {'0.2.2': {'0.2.1': release_021},
              '0.2.3': {'0.2.1': release_021, '0.2.2': release_022},
              '0.2.4': {'0.2.1': release_021, '0.2.2': release_022, '0.2.3': release_023},
              '0.2.6': {'0.2.1': release_021, '0.2.2': release_022, '0.2.3': release_023,
                        '0.2.4': release_024},
              '0.2.8': {'0.2.1': release_021, '0.2.2': release_022, '0.2.3': release_023,
                        '0.2.4': release_024, '0.2.6': release_026},
              target_release: {'0.2.1': release_021, '0.2.2': release_022, '0.2.3': release_023,
                               '0.2.4': release_024, '0.2.6': release_026, '0.2.8': release_028}}
service = f"""# Managed by Continuity setup
[Unit]
Description=Continuity gateway
Wants=network-online.target
After=network-online.target

[Service]
Type=exec
DynamicUser=yes
User=continuity-gateway
LoadCredential=gateway.key:{state}/gateway.key
LoadCredential=gateway.pem:{state}/gateway.pem
LoadCredential=device.pem:{state}/device.pem
LoadCredential=server.json:{state}/server.json
WorkingDirectory=%d
ExecStart={binary} serve server.json
Restart=on-failure
RestartSec=5s
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes

[Install]
WantedBy=multi-user.target
"""


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def systemctl(*args):
    result = subprocess.run(['systemctl', '--no-pager', *args], stdout=subprocess.PIPE,
                            stdin=subprocess.DEVNULL, text=True, timeout=60)
    absent = args[0] == 'show' and result.returncode == 4 and 'LoadState=not-found' in result.stdout.splitlines()
    require(result.returncode == 0 or absent, 'systemctl ' + ' '.join(args) + ' failed. Check systemd and journalctl -u ' + unit.name)
    return result.stdout.strip()


def status():
    fields = 'LoadState,FragmentPath,DropInPaths,ActiveState,SubState,MainPID,NeedDaemonReload,DynamicUser,User'
    output = systemctl('show', '--property=' + fields, unit.name)
    return dict(line.split('=', 1) for line in output.splitlines())


def literal(value):
    require(re.fullmatch('[0-9a-fA-F:.]+', value), 'Expected a numeric VPS IP address.')
    ip = ipaddress.ip_address(value)
    ip = getattr(ip, 'ipv4_mapped', None) or ip
    require(not (ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_loopback
                 or str(ip) == '255.255.255.255'),
            'Use a reachable, unicast VPS IP address.')
    return ip


# The original managed installers could only produce a single-address
# manifest. Do not infer dual-stack support from an executable pin.
single_only = ('0.2.1', '0.2.2', '0.2.3')


def dual_addresses(ssh, address, alternate):
    require(len(ssh) == 4 and address, 'Dual-stack setup needs a primary IP and a direct SSH connection.')
    ips = (literal(address), literal(alternate))
    require(tuple(map(str, ips)) == (address, alternate) and ips[0].version != ips[1].version,
            'Use one canonical IPv4 and one IPv6 address, without mapped IPs.')
    require(ipaddress.ip_address(ssh[2]) == ips[0],
            'For dual-stack setup SSH must reach the primary IP directly, without NAT.')
    # Match the Mac's native address policy across Python versions. In
    # particular, never treat a translation prefix as a second public address.
    v4, v6 = sorted(ips, key=lambda ip: ip.version)
    reserved = ('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
                '172.16.0.0/12', '192.0.0.0/24', '192.88.99.0/24', '192.168.0.0/16',
                '198.18.0.0/15', '224.0.0.0/4', '240.0.0.0/4')
    require(not any(v4 in ipaddress.ip_network(net) for net in reserved)
            and v6 in ipaddress.ip_network('2000::/3')
            and not any(v6 in ipaddress.ip_network(net) for net in ('2001::/23', '2002::/16')),
            'Dual-stack setup requires native public unicast addresses on the same VPS.')
    # A bind alone can also succeed for nonlocal addresses or subnet broadcasts.
    try:
        result = subprocess.run(['ip', '-j', 'address', 'show'], check=True, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
        links = json.loads(result.stdout)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise RuntimeError('Dual-stack setup needs iproute2 with ip -j address show.') from error
    assigned, broadcasts = set(), set()
    for link in links:
        for item in link.get('addr_info', []):
            if item.get('local') and not item.get('tentative') and not item.get('dadfailed'):
                assigned.add(ipaddress.ip_address(item['local']))
            if item.get('broadcast'):
                broadcasts.add(ipaddress.ip_address(item['broadcast']))
    require(set(ips) <= assigned - broadcasts, 'Both IPs must be assigned directly to this VPS.')
    return ips


def certificate(pem):
    # Never return or store extra PEM blocks, including a trailing private key.
    try:
        text = pem.decode('ascii')
        der = ssl.PEM_cert_to_DER_cert(text)
        if ssl.DER_cert_to_PEM_cert(der) != text:
            raise ValueError()
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=text)
    except (ValueError, ssl.SSLError) as error:
        raise RuntimeError('Expected exactly one public certificate.') from error
    return pem


def download(version, arch, digest):
    name = f'continuity-{version}-linux-{arch}.tar.gz'
    url = f'https://github.com/Mergemat/continuity/releases/download/v{version}/{name}'
    print('Downloading and verifying ' + name, file=sys.stderr)
    limit = 64 * 1024 * 1024
    with urllib.request.urlopen(url, timeout=45) as response:
        require(response.geturl().startswith('https://'), 'Release download requires HTTPS.')
        data = response.read(limit + 1)
    require(len(data) <= limit and hashlib.sha256(data).hexdigest() == digest,
            'Linux archive checksum mismatch. No binary was run.')
    # Only read the expected regular file, never extract paths from the archive.
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
        entry = archive.getmember('continuity')
        require(entry.isfile() and 0 < entry.size <= limit, 'Invalid Linux release binary.')
        return archive.extractfile(entry).read()


def check_port(ip, port):
    for proto, kind in [('TCP', socket.SOCK_STREAM), ('UDP', socket.SOCK_DGRAM)]:
        with socket.socket(socket.AF_INET if ip.version == 4 else socket.AF_INET6, kind) as sock:
            try:
                sock.bind((str(ip), port))
            except OSError as error:
                raise RuntimeError(f'Cannot bind {proto} port {port} on {ip}: {error}. Choose a free port.') from error


def listening(pid, port, ips):
    # /proc/net uses native-endian 32-bit words for both IP families.
    def endpoint(ip):
        raw = ip.packed
        addr = ''.join(f'{int.from_bytes(raw[i:i+4], sys.byteorder):08X}' for i in range(0, len(raw), 4))
        return f'{addr}:{port:04X}'

    proc = proc_root / pid
    try:
        sockets = {os.readlink(fd) for fd in (proc / 'fd').iterdir()}
        for proto in ['tcp', 'udp']:
            missing = {endpoint(ip) for ip in ips}
            for table in (proc / 'net' / proto, proc / 'net' / (proto + '6')):
                if not table.exists():
                    continue
                for line in table.read_text().splitlines()[1:]:
                    row = line.split()
                    # A connected UDP socket does not accept arbitrary peers.
                    if (row[1] in missing and f'socket:[{row[9]}]' in sockets
                            and not row[2].strip('0:') and (proto == 'udp' or row[3] == '0A')):
                        missing.remove(row[1])
            if missing:
                return False
        return True
    except FileNotFoundError:
        return False


def start(port, ips):
    systemctl('start', unit.name)
    for _ in range(30):
        current = status()
        if current.get('ActiveState') == 'active' and listening(current['MainPID'], port, ips):
            return
        time.sleep(0.2)
    raise RuntimeError(f'Gateway failed to listen on TCP and UDP {port} on every address. Check journalctl -u {unit.name}.')


def regular(path):
    require(not path.is_symlink() and path.is_file() and path.stat().st_uid == os.geteuid()
            and not path.stat().st_mode & 0o022, f'Conflicting or unsafe file {path}.')
    return path.read_bytes()


def trusted_directory(folder):
    require(not folder.is_symlink() and folder.is_dir() and folder.stat().st_uid == os.geteuid()
            and not folder.stat().st_mode & 0o022, f'Missing or unsafe directory {folder}.')


def manifest(settings):
    require(not (state / 'gateway.key').lstat().st_mode & 0o077, 'Gateway key permissions must be private.')
    hashes = {p.name: hashlib.sha256(regular(p)).hexdigest()
              for p in (binary, state / 'gateway.key', state / 'gateway.pem')}
    return dict(settings, hashes=hashes)


def encoded_manifest(data):
    return json.dumps(data, sort_keys=True).encode()


def verify_key():
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(
            state / 'gateway.pem', state / 'gateway.key', password=b'')
    except ssl.SSLError as error:
        raise RuntimeError('Unable to verify the paired gateway key and certificate.') from error


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def update(settings, arch, ips, port, sources, target, executable, saved, installed):
    # A hard link to the original executable is the durable undo record.
    # Its name commits to both complete manifests, including the device,
    # address, grants, original key hashes and release-specific pins.
    managed = state / 'managed.json'
    stage = state / '.upgrade-stage'
    records = {state / ('.upgrade-' + hashlib.sha256(old + target).hexdigest()): old for old in sources}
    pending = [path for path in records if os.path.lexists(path)]
    drift = 'Unrecognized or modified managed gateway. Refusing to upgrade.'
    credentials = [state / name for name in ('gateway.pem', 'gateway.key', 'device.pem', 'server.json')]
    require(len(pending) <= 1 and set(home.iterdir()) == {binary, state}
            and set(state.iterdir()) == set(credentials + [managed] + pending +
                ([stage] if pending and os.path.lexists(stage) else [])), drift)
    require(home.stat().st_mode & 0o7777 == 0o755 and state.stat().st_mode & 0o7777 == 0o700
            and enabled.lstat().st_uid == os.geteuid() and binary.stat().st_dev == state.stat().st_dev, drift)
    for path in credentials + [managed, unit]:
        require(path.stat().st_nlink == 1 and path.stat().st_mode & 0o7777 ==
                (0o644 if path == unit else 0o600), drift)
    require(binary.stat().st_mode & 0o7777 == 0o755, drift)

    def process(recover=False):
        current = status()
        require(current.get('LoadState') == 'loaded' and current.get('FragmentPath') == str(unit)
                and current.get('NeedDaemonReload') == 'no' and not current.get('DropInPaths')
                and current.get('DynamicUser') == 'yes' and current.get('User') == unit.stem
                and not os.path.lexists(str(unit) + '.d')
                and regular(unit) == service.encode() and os.readlink(enabled) == str(unit), drift)
        if current.get('ActiveState') != 'active':
            if (recover and current.get('ActiveState') == 'activating' and current.get('SubState') == 'auto-restart'
                    and current.get('MainPID') == '0'):
                systemctl('stop', unit.name)
                return None
            require(current.get('ActiveState') in ('failed', 'inactive') and current.get('MainPID') == '0', drift)
            return None
        pid = current['MainPID']
        require(re.fullmatch('[1-9][0-9]*', pid), drift)
        proc = proc_root / pid
        attrs = dict(line.split(':', 1) for line in (proc / 'status').read_text().splitlines() if ':' in line)
        require(min(map(int, attrs['Uid'].split())) > 0 and int(attrs['CapEff'], 16) == 0
                and int(attrs['NoNewPrivs']) == 1, drift)
        for path in credentials:
            require((proc / 'cwd' / path.name).read_bytes() == regular(path), drift)
        return proc

    def healthy():
        proc = process()
        return proc and binary.samefile(proc / 'exe') and listening(proc.name, port, ips)

    def restart():
        systemctl('restart', unit.name)
        for _ in range(30):
            if healthy():
                return
            time.sleep(0.2)
        raise RuntimeError('The new process did not acquire both gateway listeners.')

    def publish(dest, data, mode):
        with stage.open('xb') as f:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        os.replace(stage, dest)
        sync_dir(dest.parent)

    def finish():
        backup.unlink()
        sync_dir(state)

    def restore():
        # Never consume the only backup until the original is running.
        require(regular(managed) == old and hashlib.sha256(regular(backup)).hexdigest() == sources[old], drift)
        if os.path.lexists(stage):
            require(not stage.is_symlink() and stage.is_file() and stage.stat().st_uid == os.geteuid()
                    and (stage.stat().st_nlink == 1 and stage.stat().st_mode & 0o7777 in (0o600, 0o755)
                         or stage.samefile(backup)), drift)
        proc = process(recover=True)
        if proc and not backup.samefile(proc / 'exe'):
            require(binary.samefile(proc / 'exe') and hashlib.sha256(regular(binary)).hexdigest() == executable, drift)
            systemctl('stop', unit.name)
        if os.path.lexists(stage):
            stage.unlink()
        if not backup.samefile(binary):
            os.link(backup, stage)
            os.replace(stage, binary)
            sync_dir(home)
        if not healthy():
            restart()
        finish()

    if pending:
        backup = pending[0]
        old = records[backup]
        require(hashlib.sha256(regular(backup)).hexdigest() == sources[old]
                and backup.stat().st_mode & 0o7777 == 0o755 and saved in (old, target)
                and installed == (sources[old] if backup.samefile(binary) else executable)
                and binary.stat().st_nlink == 1 + backup.samefile(binary)
                and backup.stat().st_nlink == 1 + backup.samefile(binary)
                    + (os.path.lexists(stage) and not stage.is_symlink() and stage.samefile(backup)), drift)
        if saved == target:
            require(installed == executable and not os.path.lexists(stage) and healthy(), drift)
            finish()
            return
        restore()
        raise RuntimeError('Recovered the original gateway. Repeat --upgrade-gateway to try the upgrade again.')

    require(binary.stat().st_nlink == 1 and (installed == executable if saved == target
            else sources.get(saved) == installed) and healthy(), drift)
    if saved == target:
        return
    old = saved
    backup = next(path for path in records if records[path] == old)
    def snapshot():
        return [(p.lstat().st_ino, p.lstat().st_ctime_ns) for p in
                [home, state, binary, managed, unit, enabled] + credentials]
    before = snapshot()
    contents = download(settings['version'], arch, settings['archive'])
    require(hashlib.sha256(contents).hexdigest() == executable, 'Linux binary checksum mismatch. No binary was run.')
    require(snapshot() == before and regular(managed) == old and hashlib.sha256(regular(binary)).hexdigest() == sources[old]
            and healthy(), drift)
    os.link(binary, backup)
    try:
        sync_dir(state)
        publish(binary, contents, 0o755)
        require(hashlib.sha256(regular(binary)).hexdigest() == executable, drift)
        restart()
        # The manifest is the commit point. No config, unit or key changes.
        publish(managed, target, 0o600)
    except BaseException:
        if regular(managed) == old:
            try:
                restore()
            except BaseException as error:
                raise RuntimeError('Rollback incomplete. Retry the exact same --upgrade-gateway command.') from error
        raise
    finish()


def provision(settings, pem, ips, port, arch, executable, pin, upgrade):
    def bind(ip):
        return f'[{ip}]:{port}' if ip.version == 6 else f'{ip}:{port}'

    grant = dict(certificate='device.pem', web=True, udp=True, auto_limit=True)
    if settings['all_ports']:
        grant.update(tcp_ports='1-52,54-65535', udp_ports='1-52,54-65535')
    server = dict(listen=bind(ips[0]), identity='gateway', devices=[grant])
    if len(ips) == 2:
        server['alternate_listen'] = bind(ips[1])
    config = json.dumps(server).encode()
    for folder in (home.parent, unit.parent, enabled.parent):
        trusted_directory(folder)
    current = status()
    require(not current.get('DropInPaths') and not os.path.lexists(str(unit) + '.d'),
            'Existing systemd overrides conflict with Continuity setup.')
    if os.path.lexists(home):
        for folder in (home, state):
            trusted_directory(folder)
        # Serialize all retries and upgrades without creating a lock file.
        lock = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = status()
        require(not current.get('DropInPaths'), 'Existing systemd overrides conflict with Continuity setup.')
        require(current.get('FragmentPath') == str(unit) and regular(unit) == service.encode()
                and enabled.is_symlink() and os.readlink(enabled) == str(unit),
                'Existing gateway service differs. Refusing to replace it.')
        require(regular(state / 'device.pem') == pem, 'Gateway already belongs to another device.')
        mismatch = 'Existing gateway settings, device, version or files differ. Nothing was changed.'
        require(regular(state / 'server.json') == config, mismatch)
        saved = regular(state / 'managed.json')
        expected = manifest(settings)
        if pin:
            bound = (settings['address'] + '\n').encode() + regular(state / 'gateway.pem')
            require(hashlib.sha256(bound).hexdigest() == pin, 'Gateway identity differs from the existing pairing.')
        # Reconstruct each complete release manifest independently. The
        # current executable must be checked separately during crash recovery.
        sources = {}
        for version, pins in compatible.get(settings['version'], {}).items():
            if 'alternate' in settings and version in single_only:
                continue
            archive, previous = pins[arch]
            original = dict(expected, version=version, archive=archive, hashes=dict(expected['hashes'], continuity=previous))
            sources[encoded_manifest(original)] = previous
        if upgrade:
            verify_key()
            target = encoded_manifest(dict(expected, hashes=dict(expected['hashes'], continuity=executable)))
            update(settings, arch, ips, port, sources, target, executable, saved, expected['hashes']['continuity'])
            return
        require(not any(p.name.startswith('.upgrade-') for p in state.iterdir()),
                'Gateway upgrade interrupted. Retry with the same --upgrade-gateway command.')
        if saved == encoded_manifest(expected):
            require(expected['hashes']['continuity'] == executable, 'Installed Linux binary checksum mismatch.')
        else:
            require(pin and sources.get(saved) == expected['hashes']['continuity'], mismatch)
            require(current.get('ActiveState') == 'active',
                    'The paired gateway must already be running its original binary.')
        if pin:
            verify_key()
        if current.get('ActiveState') != 'active':
            for ip in ips:
                check_port(ip, port)
            start(port, ips)
        else:
            require(current.get('LoadState') == 'loaded' and binary.samefile(proc_root / current['MainPID'] / 'exe'),
                    'The gateway must already be running its original binary.')
            require(listening(current['MainPID'], port, ips),
                    'Existing gateway is not listening on TCP and UDP on every address.')
        return

    require(not pin, 'Paired gateway is missing. Refusing to install a replacement.')
    require(current.get('LoadState') == 'not-found' and not os.path.lexists(unit)
            and not os.path.lexists(enabled), f'Existing {unit.name} conflicts with this setup.')
    # DynamicUser would otherwise reuse a static account and its privileges.
    for lookup in (pwd.getpwnam, grp.getgrnam):
        try:
            lookup(unit.stem)
        except KeyError:
            continue
        raise RuntimeError(f'Existing account or group {unit.stem} conflicts with this setup.')
    for ip in ips:
        check_port(ip, port)
    contents = download(settings['version'], arch, settings['archive'])
    require(hashlib.sha256(contents).hexdigest() == executable, 'Linux binary checksum mismatch. No binary was run.')
    home.mkdir(mode=0o700)
    wrote_unit = linked = starting = False
    try:
        state.mkdir(mode=0o700)
        binary.write_bytes(contents)
        binary.chmod(0o755)
        (state / 'device.pem').write_bytes(pem)
        (state / 'server.json').write_bytes(config)
        sans = ','.join(map(str, ips)) if len(ips) == 2 else settings['address']
        subprocess.run([str(binary), 'keygen', '-id', 'gateway', '-ips', sans, '-days', '90'],
                       cwd=state, check=True, stdout=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=15)
        certificate(regular(state / 'gateway.pem'))
        (state / 'managed.json').write_bytes(encoded_manifest(manifest(settings)))
        home.chmod(0o755)
        with unit.open('x') as f:
            wrote_unit = True
            f.write(service)
        unit.chmod(0o644)
        # Create only the one enablement link we own, without replacing aliases.
        enabled.symlink_to(unit)
        linked = True
        systemctl('daemon-reload')
        current = status()
        require(current.get('FragmentPath') == str(unit) and not current.get('DropInPaths'),
                'A different gateway service or systemd override is loaded.')
        starting = True
        start(port, ips)
    except BaseException:
        if starting:
            systemctl('stop', unit.name)
        if linked:
            enabled.unlink()
        if wrote_unit:
            unit.unlink()
        shutil.rmtree(home)
        if wrote_unit:
            systemctl('daemon-reload')
        raise


def main(version, amd64, arm64, bin_amd64, bin_arm64, port, address, encoded, device, all_ports, client_time, pin, upgrade, alternate):
    # Both freshly minted certificates must be usable immediately. Allow
    # less than their one-minute backdate for clock drift and SSH login.
    require(re.fullmatch(r'[0-9]{1,12}', client_time) and abs(time.time() - int(client_time)) < 50,
            'Clock check failed. If login took a minute, retry. Otherwise sync the Mac and VPS clocks first.')
    require(all_ports in ("true", "false"), "Invalid destination policy.")
    require(os.geteuid() == 0, 'Run setup with a root SSH login to the VPS.')
    require(sys.platform == 'linux' and sys.version_info >= (3, 8), 'Linux and Python 3.8+ are required.')
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(os.uname().machine)
    require(arch, 'Expected an x86_64 or aarch64 Linux VPS.')
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?', version)
            and len(version) <= 128, 'Invalid release version.')
    require(all(re.fullmatch('[0-9a-fA-F]{64}', h) for h in (amd64, arm64)), 'Invalid archive checksum.')
    require(all(re.fullmatch('[0-9a-fA-F]{64}', h) for h in (bin_amd64, bin_arm64)), 'Invalid binary checksum.')
    require(not pin or re.fullmatch('[0-9a-f]{64}', pin), 'Invalid gateway pin.')
    require(upgrade == 'false' or upgrade == 'true' and version == target_release and pin and address,
            'Gateway upgrade requires a paired device, a pinned address and a supported release.')
    require(re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}', device), 'Invalid device identifier.')
    require(re.fullmatch('[1-9][0-9]{3,4}', port) and 1024 <= int(port) <= 65535, 'Choose a port from 1024 to 65535.')
    require(len(encoded) <= 16384, 'Device certificate is too large.')
    pem = certificate(base64.b64decode(encoded, validate=True))
    ssh = os.environ.get('SSH_CONNECTION', '').split()
    require(not alternate or version not in single_only, 'Dual-stack pairing requires Continuity 0.2.4 or later.')
    ips = dual_addresses(ssh, address, alternate) if alternate else (literal(ssh[2] if len(ssh) == 4 else address),)
    ip = ips[0]
    if not address and any(ip in ipaddress.ip_network(net) for net in
                           ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7')):
        raise RuntimeError('SSH reached a private address. Retry with --address and the IP reachable from your Mac.')
    address = str(literal(address) if address else ip)
    require(shutil.which('systemctl'), 'The VPS needs systemd 247+ and systemctl.')
    manager = re.match('[0-9]+', systemctl('show', '--property=Version', '--value'))
    require(manager and int(manager[0]) >= 247, 'The VPS needs systemd 247+ for protected credentials.')
    settings = dict(device=device, version=version, address=address, all_ports=all_ports == "true", archive=dict(amd64=amd64, arm64=arm64)[arch].lower())
    if alternate:
        settings['alternate'] = alternate
    executable = dict(amd64=bin_amd64, arm64=bin_arm64)[arch].lower()
    provision(settings, pem, ips, int(port), arch, executable, pin, upgrade == 'true')
    public = certificate(regular(state / 'gateway.pem'))
    print('CONTINUITY_READY', address, port, base64.b64encode(public).decode('ascii'))


if __name__ == '__main__':
    def interrupted(*_):
        raise InterruptedError('SSH setup interrupted.')
    signal.signal(signal.SIGHUP, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    try:
        main(*sys.argv[1:])
    except Exception as error:
        sys.exit('Continuity setup failed: ' + str(error))
PY
