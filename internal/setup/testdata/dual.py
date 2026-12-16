"""Exercise the embedded sh -s installer with a private filesystem and fake VPS."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import time

top = Path(sys.argv[1]).resolve()
os.umask(0o077)
script = (top / 'installer').read_text()
case = top / 'vps'
home = case / 'opt/continuity-gateway'
state = home / 'state'
unit = case / 'units/continuity-gateway.service'
enabled = unit.parent / 'multi-user.target.wants' / unit.name
proc = case / 'proc/42'
v4, v6 = '192.0.2.42', '2001:db8::42'
calls = 0

# All commands, network access, accounts and service state are synthetic.
fake = r"""
fault = os.environ['FAULT']
proc = proc_root / '42'
def log(msg):
    with open('actions', 'a') as f:
        print(msg, file=f)
def lookup(name):
    raise KeyError(name)
pwd.getpwnam = grp.getgrnam = lookup
shutil.which = lambda name: '/fake/systemctl'
time.sleep = lambda seconds: None
class FakeSocket:
    def __init__(self, family, kind):
        self.family, self.kind = family, kind
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def bind(self, addr):
        ip, port = addr
        assert port == 8443 and self.family == (socket.AF_INET6 if ':' in ip else socket.AF_INET)
        action = ('tcp ' if self.kind == socket.SOCK_STREAM else 'udp ') + ip
        log(action)
        if fault == action:
            raise OSError('Address already in use')
socket.socket = FakeSocket

class Response(io.BytesIO):
    def geturl(self): return 'https://local.invalid/'
def fetch(url, **kwargs):
    log('download')
    return Response(Path(os.environ['ARCHIVE']).read_bytes())
urllib.request.urlopen = fetch

def command(args, **kwargs):
    if args == ['ip', '-j', 'address', 'show']:
        if fault == 'no-ip': raise FileNotFoundError()
        return subprocess.CompletedProcess(args, 0, Path('assigned').read_bytes())
    assert args == [str(binary), 'keygen', '-id', 'gateway', '-ips', os.environ['SANS'], '-days', '90']
    log('keygen')
    for suffix in ('.pem', '.key'):
        (state / ('gateway' + suffix)).write_bytes(Path('../' + os.environ['CERT'] + suffix).read_bytes())
subprocess.run = command

def systemctl(cmd, *args):
    active = Path('active')
    if cmd == 'show':
        if args[0] == '--property=Version': return '252'
        if not unit.exists(): return 'LoadState=not-found'
        return (f'LoadState=loaded\nFragmentPath={unit}\nDynamicUser=yes\nUser={unit.stem}\nNeedDaemonReload=no\n'
                + ('MainPID=42\nActiveState=active' if active.exists() else 'MainPID=0\nActiveState=inactive'))
    log(cmd)
    if cmd == 'daemon-reload': return
    if cmd == 'stop':
        active.unlink()
        return
    assert cmd in ('start', 'restart')
    active.touch()
    for name in ('gateway.pem', 'gateway.key', 'device.pem', 'server.json'):
        (proc / 'cwd' / name).write_bytes((state / name).read_bytes())
    for table in ('tcp', 'udp', 'tcp6', 'udp6'):
        missing = fault == table and (cmd == 'start' or binary.read_bytes() == b'new')
        (proc / 'net' / table).write_bytes(b'' if missing else Path(table).read_bytes())

# Test a future compatible gateway upgrade without relying on release constants.
target_release = '8.0.1'
compatible[target_release] = {'8.0.0': {'amd64': (hashlib.sha256(Path('old.tar.gz').read_bytes()).hexdigest(),
                                                   hashlib.sha256(b'old').hexdigest())}}
for legacy in ('0.2.1', '0.2.2', '0.2.3'):
    compatible[target_release][legacy] = compatible[target_release]['8.0.0']
"""
for old, new in [
    ("Path('/opt/continuity-gateway')", "Path.cwd() / 'opt/continuity-gateway'"),
    ("Path('/etc/systemd/system/continuity-gateway.service')", "Path.cwd() / 'units/continuity-gateway.service'"),
    ("Path('/proc')", "Path.cwd() / 'proc'"),
    ('os.geteuid() == 0', 'True'), ("sys.platform == 'linux'", 'True'),
    ('os.uname().machine', "'x86_64'"), ("if __name__ == '__main__':", fake + "\nif __name__ == '__main__':"),
]:
    assert script.count(old) == 1, old
    script = script.replace(old, new)

def sha(data): return hashlib.sha256(data).hexdigest()
def b64(data): return base64.b64encode(data).decode()
def actions(): return (case / 'actions').read_text().splitlines()
def snapshot(): return {p: p.read_bytes() for p in [*state.iterdir(), home / 'continuity', unit]}

def reset(name='v4'):
    global cert, label, ips, pin
    if case.exists(): shutil.rmtree(case)
    for path in (home.parent, enabled.parent, proc / 'cwd', proc / 'net', proc / 'fd'):
        path.mkdir(parents=True)
    label = name
    ips = {'v4': [v4, v6], 'v6': [v6, v4], 'single': [v4]}[name]
    cert = (top / (label + '.pem')).read_bytes()
    pin = sha((ips[0] + '\n').encode() + cert)
    (case / 'assigned').write_text(json.dumps([{'addr_info': [
        {'local': v4, 'broadcast': '192.0.2.255'}, {'local': v6}, {'local': '2001:db8::43'}]}]))
    for exe in ('old', 'new'):
        with tarfile.open(case / (exe + '.tar.gz'), 'w:gz') as archive:
            entry = tarfile.TarInfo('continuity')
            entry.size = len(exe)
            archive.addfile(entry, io.BytesIO(exe.encode()))
    (proc / 'exe').symlink_to(home / 'continuity')
    (proc / 'status').write_text('Uid: 61001 61001 61001 61001\nNoNewPrivs: 1\nCapEff: 00000000\n')
    for i, table in enumerate(('tcp', 'udp', 'tcp6', 'udp6'), 101):
        (proc / 'fd' / str(i)).symlink_to(f'socket:[{i}]')
        addr = 'B80D0120000000000000000042000000' if table.endswith('6') else '2A0200C0'
        status = '0A' if table.startswith('tcp') else '07'
        (case / table).write_text(f'header\n0: {addr}:20FB 0000:0000 {status} - - - - - {i}\n')

def run(error='', fault='', ssh=None, paired=False, upgrade=False, new=False, **opts):
    global calls
    name = 'new' if upgrade or new else 'old'
    archive = name + '.tar.gz'
    digest, exe = sha((case / archive).read_bytes()), sha(name.encode())
    args = dict(version='8.0.1' if name == 'new' else '8.0.0', sha_amd64=digest, sha_arm64=digest,
                bin_amd64=exe, bin_arm64=exe, address=ips[0], port=8443, device='mac-test',
                device_cert=b64((top / 'device.pem').read_bytes()), client_time=int(time.time()),
                gateway_pin=pin if paired or upgrade else '', upgrade_gateway=str(upgrade).lower())
    if len(ips) == 2: args['alternate'] = ips[1]
    args.update(opts)
    if ssh is None: ssh = ips[0]
    payload = ''.join(f"{k}='{v}'\n" for k, v in args.items()) + script
    (case / 'actions').write_text('')
    result = subprocess.run(['/bin/sh', '-s'], input=payload.encode(), cwd=case, timeout=15, capture_output=True,
        env={'SSH_CONNECTION': f'198.51.100.1 12345 {ssh} 22' if ssh else '', 'ARCHIVE': archive,
             'FAULT': fault, 'CERT': label, 'SANS': ','.join(ips)})
    calls += 1
    msg = result.stderr.decode()
    assert 'PRIVATE KEY' not in msg and 'Traceback' not in msg, msg
    if error:
        assert result.returncode == 1 and not result.stdout and error in msg, (error, msg, actions())
    else:
        assert result.returncode == 0 and result.stdout == f'CONTINUITY_READY {ips[0]} 8443 {b64(cert)}\n'.encode(), msg

reset()
for legacy in ('0.2.1', '0.2.2', '0.2.3'):
    run('requires Continuity 0.2.4', version=legacy)
    assert not actions() and not home.exists()
for bad in (v4, '198.51.100.1', '::', '::1', 'fe80::1', 'ff02::1', '2001:db8::42%eth0',
            '::ffff:192.0.2.42', 'not-an-ip', '[2001:db8::42]:8443'):
    run('setup failed', alternate=bad)
    assert not actions() and not home.exists()
for bad in ('0.0.0.0', '127.0.0.1', '169.254.3.2', '224.0.0.1', '255.255.255.255', '::ffff:192.0.2.42'):
    run('setup failed', address=bad, ssh=bad)
    assert not actions() and not home.exists()
for bad in ('0.0.1.2', '10.1.2.3', '100.64.0.1', '172.16.0.1', '192.0.0.9', '192.88.99.1', '192.168.1.2',
            '198.19.255.255', '240.0.0.1', 'fd00::1', '64:ff9b::c000:22a', '64:ff9b:1::a', '2001::1',
            '2001:1ff::1', '2002:c000:22a::1', '4000::1'):
    if ':' in bad:
        run('native public unicast', alternate=bad)
    else:
        run('native public unicast', address=bad, ssh=bad)
    assert not actions() and not home.exists()
for ssh in ('', '10.0.0.1', '192.0.2.43', '::ffff:192.0.2.42', v6):
    run('direct', ssh=ssh)
    assert not actions()
run('primary IP', address='')
run('iproute2', fault='no-ip')
run('assigned directly', alternate='2001:db8::44')
(case / 'assigned').write_text('bad JSON')
run('iproute2')
for invalid in ([{'local': v6}], [{'local': v4}, {'local': v6, 'tentative': True}],
                [{'local': v4}, {'local': v6, 'dadfailed': True}],
                [{'local': '192.0.2.41', 'broadcast': v4}, {'local': v4}, {'local': v6}]):
    (case / 'assigned').write_text(json.dumps([{'addr_info': invalid}]))
    run('assigned directly')
    assert not actions() and not home.exists()
for table in ('tcp', 'udp', 'tcp6', 'udp6'):
    reset()
    ip = v6 if table.endswith('6') else v4
    run('Cannot bind', fault=table.rstrip('6') + ' ' + ip)
    assert 'download' not in actions() and not home.exists() and not unit.exists() and not enabled.is_symlink()
    run('failed to listen', fault=table)
    assert 'stop' in actions() and not home.exists() and not unit.exists() and not enabled.is_symlink()

for name in ('single', 'v4', 'v6'):
    reset(name)
    run()
    assert actions() == [p + ' ' + ip for ip in ips for p in ('tcp', 'udp')] + ['download', 'keygen', 'daemon-reload', 'start']
    before = snapshot()
    server = dict(listen='[2001:db8::42]:8443' if name == 'v6' else '192.0.2.42:8443', identity='gateway',
                  devices=[dict(certificate='device.pem', web=True, udp=True, auto_limit=True)])
    meta = dict(device='mac-test', version='8.0.0', address=ips[0], all_ports=False, archive=sha((case/'old.tar.gz').read_bytes()),
                hashes={p.name: sha(before[p]) for p in (home/'continuity', state/'gateway.key', state/'gateway.pem')})
    if name != 'single':
        server['alternate_listen'] = '192.0.2.42:8443' if name == 'v6' else '[2001:db8::42]:8443'
        meta['alternate'] = ips[1]
    assert before[state/'server.json'] == json.dumps(server).encode()
    assert before[state/'managed.json'] == json.dumps(meta, sort_keys=True).encode()
    run()  # SSH disconnected before the Mac saved its first pin.
    run(paired=True)
    run(paired=True, new=True)  # Compatible older gateway stays read-only.
    assert actions() == [] and snapshot() == before
    if name == 'single':
        run('differ', alternate=v6, paired=True)
    else:
        run('differ', alternate='', paired=True)
        run('differ', address=ips[1], alternate=ips[0], ssh=ips[1], paired=True)
        run('identity differs', gateway_pin='0' * 64)
        if name == 'v4': run('differ', alternate='2001:db8::43', paired=True)
    assert actions() == [] and snapshot() == before

managed = state / 'managed.json'
# Even an exact binary and archive match cannot make these single-only
# releases valid dual-stack upgrade sources or read-only retry targets.
for legacy in ('0.2.1', '0.2.2', '0.2.3'):
    managed.write_bytes(before[managed].replace(b'8.0.0', legacy.encode()))
    run('differ', new=True, paired=True)
    assert not actions()
    run('modified managed gateway', upgrade=True)
    assert not actions()
    managed.write_bytes(before[managed])
    assert snapshot() == before
managed.write_text(managed.read_text().replace(v4, '192.0.2.43'))
run('differ', paired=True)
assert not actions()
managed.write_bytes(before[managed])
for table in ('tcp', 'udp', 'tcp6', 'udp6'):
    net = proc / 'net' / table
    raw = net.read_text()
    addr = raw.split()[2].split(':')[0]
    for changed in (raw.replace(addr, '0' * len(addr)), raw.rsplit(' ', 1)[0] + ' 999\n',
                    raw.replace(' 0A ', ' 01 ') if table.startswith('tcp') else raw.replace('0000:0000', 'ABCD:0010'),
                    raw.replace(':20FB', ':20FC')):
        net.write_text(changed)
        run('not listening', paired=True)
        assert not actions() and snapshot() == before
    run('modified managed gateway', upgrade=True)
    assert not actions() and snapshot() == before
    net.write_text(raw)
    run('did not acquire', upgrade=True, fault=table)
    assert actions() == ['download', 'restart', 'stop', 'restart'] and snapshot() == before
run(upgrade=True)
assert actions() == ['download', 'restart']
run(upgrade=True)
run(new=True, paired=True)
assert actions() == [] and (home / 'continuity').read_bytes() == b'new'
for path in (unit, state/'server.json', state/'gateway.pem', state/'gateway.key', state/'device.pem'):
    assert path.read_bytes() == before[path]
print(calls, 'isolated dual-stack installer checks passed')
