"""Drive the actual embedded sh -s script with no root, network or real service."""
import base64, hashlib, io, ipaddress, json, os, pathlib, shutil, subprocess, sys, tarfile, time
from pathlib import Path

top = Path(sys.argv[1]).resolve()
os.umask(0o077)
script = (top/'installer').read_text()
release_dir = os.getenv('CONTINUITY_TEST_RELEASES')
arch = 'arm64'
machine = 'aarch64'
device = 'mac-1234567890abcdef'
address = '192.0.2.42'
cert = (top/'gateway.pem').read_bytes()
client = (top/'device.pem').read_bytes()
sha = lambda data: hashlib.sha256(data).hexdigest()
b64 = lambda data: base64.b64encode(data).decode()
pin = sha((address+'\n').encode()+cert)
folder = top/'case'
target = b'candidate Linux executable\n'
source = b'original Linux executable\n'
fake = r"""
# All state lives under the harness's private directory, including /proc.
fault = os.getenv('FAULT')
def log(msg):
    with open('actions','a') as f: print(msg,file=f)
def crash(where):
    if where == fault:
        os._exit(91)
def systemctl(*args):
    cmd = args[0]
    if cmd == 'show' and args[1] == '--property=Version': return '252'
    assert args[-1] == unit.name
    if cmd == 'show':
        active = Path('active').exists()
        if Path('retrying').exists():
            return (f'LoadState=loaded\nFragmentPath={unit}\nMainPID=0\nActiveState=activating\nSubState=auto-restart\n'
                    f'DynamicUser=yes\nNeedDaemonReload=no\nUser={unit.stem}\nDropInPaths=\n')
        return (f'LoadState=loaded\nFragmentPath={unit}\nMainPID={42 if active else 0}\n'
                + ('ActiveState=active\n' if active else 'ActiveState=inactive\n')
                + ('DynamicUser=no\n' if fault == 'static' else 'DynamicUser=yes\n')
                + ('NeedDaemonReload=yes\n' if fault == 'stale' else 'NeedDaemonReload=no\n')
                + ('DropInPaths=/unexpected.conf\n' if fault == 'override' else 'DropInPaths=\n')
                + f'User={unit.stem}')
    assert cmd in ('restart','stop')
    log(cmd)
    if Path('active').exists(): Path('active').unlink()
    if cmd == 'stop':
        if Path('retrying').exists(): Path('retrying').unlink()
        crash('crash-stop')
        return
    new = binary.read_bytes() == Path('candidate').read_bytes()
    if new and fault == 'autorestart':
        Path('retrying').touch()
        return
    if fault in ('restart','rollback') and (new or fault == 'rollback'): raise RuntimeError('restart failed')
    proc = proc_root / '42'
    (proc/'exe').unlink()
    (proc/'exe').symlink_to(binary)
    for proto in ('tcp','udp'):
        (proc/'net'/proto).write_bytes(b'' if new and fault in ('udp','crash-stop','crash-restore','crash-restore-link') and proto == 'udp' else Path('sockets').read_bytes())
    Path('active').touch()
    if new:
        crash('crash-running')
def no(*args, **kwargs):
    raise AssertionError('attempted real network, service or external command')
socket.socket = subprocess.run = no
shutil.which = lambda name: '/fake/systemctl'
time.sleep = lambda seconds: None
class Response(io.BytesIO):
    def geturl(self): return 'https://local.invalid/'
def fake_fetch(url,**kwargs):
    log('download')
    assert url == 'https://github.com/Mergemat/continuity/releases/download/v0.2.9/continuity-0.2.9-linux-'+os.getenv('ARCH')+'.tar.gz'
    if fault == 'download': raise OSError('simulated download interruption')
    if fault == 'concurrent': (state/'extra').touch()
    return Response(Path('candidate.tar.gz').read_bytes())
urllib.request.urlopen = fake_fetch
real_replace, real_link = os.replace, os.link
def replace(src,dst):
    live = proc_root/'42/exe'
    backup = next(p for p in state.iterdir() if p.name.startswith('.upgrade-') and p.name != '.upgrade-stage')
    if dst == binary and binary.samefile(backup):
        if fault == 'write': raise OSError('disk full')
        # Linux /proc/<pid>/exe names an inode even after its path is replaced.
        live.unlink()
        live.symlink_to(backup)
    if dst == state/'managed.json' and fault == 'manifest': raise OSError('disk full')
    real_replace(src,dst)
    if dst == binary and binary.samefile(backup) and live.samefile(backup):
        # The restored path and the backup now name the running inode.
        live.unlink()
        live.symlink_to(binary)
    if dst == binary: crash('crash-restore' if binary.samefile(backup) else 'crash-replaced')
    if dst == state/'managed.json': crash('crash-committed')
def link(src,dst):
    real_link(src,dst)
    if src == binary: crash('crash-backup')
    if src != binary: crash('crash-restore-link')
os.replace, os.link = replace, link
"""
def repl(old,new):
    global script
    assert script.count(old)==1,old
    script=script.replace(old,new)
repl("Path('/opt/continuity-gateway')", "Path.cwd() / 'opt/continuity-gateway'")
repl("Path('/etc/systemd/system/continuity-gateway.service')","Path.cwd() / 'units/continuity-gateway.service'")
repl("Path('/proc')","Path.cwd() / 'proc'")
repl("os.geteuid() == 0","True")
repl("sys.platform == 'linux'","True")
repl("os.uname().machine","os.getenv('MACHINE')")
repl("if __name__ == '__main__':",fake+"\nif __name__ == '__main__':")
# Use the service declaration, without executing any installer operation.
service = script.split('service = f"""',1)[1].split('"""',1)[0]
home = folder/'opt/continuity-gateway'
state = home/'state'
binary = home/'continuity'
unit = folder/'units/continuity-gateway.service'
enabled = unit.parent/'multi-user.target.wants'/unit.name
proc = folder/'proc/42'
managed = state/'managed.json'

def package(data):
    output = io.BytesIO()
    with tarfile.open(fileobj=output,mode='w:gz') as archive:
        entry=tarfile.TarInfo('continuity')
        entry.size=len(data)
        archive.addfile(entry,io.BytesIO(data))
    return output.getvalue()

def manifest(version,digest,exe):
    obj=dict(device=device,version=version,address=address,all_ports=arch=='amd64',archive=digest,
             hashes={'continuity':sha(exe),'gateway.key':sha((top/'gateway.key').read_bytes()),'gateway.pem':sha(cert)})
    return json.dumps(obj,sort_keys=True).encode()

def reset(version='0.2.1',cpu='arm64',real=False):
    global arch,machine,bind,base,base_script,oldbin,new_meta,flags,target
    if folder.exists(): shutil.rmtree(folder)
    arch=cpu
    machine='aarch64' if arch=='arm64' else 'x86_64'
    bind='10.0.0.5' if arch=='arm64' else '2001:db8::5'
    for p in (state,enabled.parent,proc/'net',proc/'fd',proc/'cwd'): p.mkdir(parents=True)
    home.chmod(0o755)
    unit.write_text(service.replace('{state}',str(state)).replace('{binary}',str(binary)))
    unit.chmod(0o644)
    enabled.symlink_to(unit)
    oldbin=source
    target = b'candidate Linux executable\n'
    base_script=script
    old_archive_hash=sha(b'oldarchive')
    if real:
        file=Path(release_dir)/('download-ct'+version.replace('.','')[1:])/f'continuity-{version}-linux-{arch}.tar.gz'
        old_archive_hash=sha(file.read_bytes())
        with tarfile.open(file,mode='r:gz') as archive:
            oldbin=archive.extractfile('continuity').read()
        if os.getenv("CONTINUITY_TEST_TARGETS"):
            target=(Path(os.environ["CONTINUITY_TEST_TARGETS"])/f"continuity-linux-{arch}").read_bytes()
    else:
        marker="if __name__ == '__main__':"
        base_script=script.replace(marker, f"release_021['{arch}']=('{old_archive_hash}','{sha(source)}')\n"+marker)
    binary.write_bytes(oldbin)
    binary.chmod(0o755)
    (folder/'active').touch()
    (folder/'actions').write_text('')
    for name in ('device.pem','gateway.key','gateway.pem'):
        (state/name).write_bytes((top/name).read_bytes())
    grant=dict(certificate='device.pem',web=True,udp=True,auto_limit=True)
    if arch=='amd64': grant.update(tcp_ports='1-52,54-65535',udp_ports='1-52,54-65535')
    endpoint=(f'[{bind}]' if ':' in bind else bind)+':8443'
    (state/'server.json').write_text(json.dumps(dict(listen=endpoint,identity='gateway',devices=[grant])))
    for name in ('device.pem','gateway.key','gateway.pem','server.json'):
        (proc/'cwd'/name).write_bytes((state/name).read_bytes())
    (proc/'exe').symlink_to(binary)
    (proc/'status').write_text('Uid: 61001 61001 61001 61001\nNoNewPrivs: 1\nCapEff: 00000000\n')
    (proc/'fd/1').symlink_to('socket:[100]')
    addr='0500000A' if arch=='arm64' else 'B80D0120000000000000000005000000'
    data='header\n0: '+addr+':20FB 0000:0000 0A - - - - - 100\n'
    (folder/'sockets').write_text(data)
    for proto in ('tcp','udp'): (proc/'net'/proto).write_text(data)
    base=manifest(version,old_archive_hash,oldbin)
    managed.write_bytes(base)
    archive=package(target)
    (folder/'candidate.tar.gz').write_bytes(archive)
    (folder/'candidate').write_bytes(target)
    new_meta=manifest('0.2.9',sha(archive),target)
    flags=dict(version='0.2.9',sha_amd64=sha(archive),sha_arm64=sha(archive),bin_amd64=sha(target),bin_arm64=sha(target),
               port='8443',address=address,device_cert=b64(client),device=device,all_ports=str(arch=='amd64').lower(),
               gateway_pin=pin,upgrade_gateway='true')

calls=0
def run(fault='',error=False,crash=False,**opts):
    global calls
    argv=dict(flags,client_time=str(int(time.time())))
    argv.update(opts)
    cmd=''.join(f"{k}='{v}'\n" for k,v in argv.items())+base_script
    process=subprocess.run(['/bin/sh','-s'],cwd=folder,input=cmd.encode(),capture_output=True,timeout=15,
        env={'ARCH':arch,'MACHINE':machine,'FAULT':fault,'SSH_CONNECTION':f'198.51.100.2 22 {bind} 22'})
    calls+=1
    msg=process.stderr.decode()
    assert 'PRIVATE KEY' not in msg and 'Traceback' not in msg,(fault,opts,msg)
    if crash:
        assert process.returncode==91 and not process.stdout,(fault,msg)
    elif error:
        assert process.returncode==1 and not process.stdout and 'Continuity setup failed:' in msg,(fault,opts,process.returncode,msg)
    else:
        assert process.returncode==0 and process.stdout==f'CONTINUITY_READY {address} 8443 {b64(cert)}\n'.encode(),(fault,msg)
    return msg

def stable(new=False):
    assert managed.read_bytes()==(new_meta if new else base)
    assert binary.read_bytes()==(target if new else oldbin)
    assert binary.stat().st_nlink==1 and binary.stat().st_mode & 0o7777 == 0o755
    assert set(p.name for p in state.iterdir())=={'device.pem','gateway.key','gateway.pem','server.json','managed.json'}
    assert (folder/'active').exists() and (proc/'exe').samefile(binary)
    for name in ('device.pem','gateway.key','gateway.pem','server.json'):
        assert (proc/'cwd'/name).read_bytes()==(state/name).read_bytes()
    assert enabled.is_symlink() and enabled.resolve()==unit

def actions(): return (folder/'actions').read_text().splitlines()

reset()
run(upgrade_gateway='false')
assert actions()==[]
run()
stable(True)
run()
run(upgrade_gateway='false')
assert actions()==['download','restart']
print('Upgrade, no-op and read-only retry passed')
for version in ('0.2.1','0.2.2','0.2.3','0.2.4','0.2.6','0.2.8') if release_dir else ():
    for cpu in ('amd64','arm64'):
        reset(version,cpu,True)
        run(upgrade_gateway='false')
        stable()
        assert actions()==[]
        run()
        stable(True)
        run()
        assert actions()==['download','restart']
        print('Verified published source',version,cpu)

for key,bad in [('device','mac-9876543210fedcba'),('device_cert',b64(cert)),('address','192.0.2.41'),('port','8444'),
                ('all_ports','true'),('gateway_pin',''),('gateway_pin','0'*64),('version','0.2.5'),('upgrade_gateway','maybe')]:
    reset()
    run(error=True,**{key:bad})
    stable()
    assert actions()==[]
for fault in ('stale','override','static'):
    reset()
    run(fault,error=True)
    assert actions()==[]
for fault in ('key','device','config','manifest','binary','archive','privileged','caps','credentials',
              'unit','enablement','overrides','perms','link','extra','wrongproc','notrunning','port','busy','lock'):
    reset()
    if fault=='key': (state/'gateway.key').write_bytes(b'bad key')
    if fault=='device': (state/'device.pem').write_bytes(cert)
    if fault=='config': (state/'server.json').write_text('{}')
    if fault=='manifest': managed.write_bytes(base+b'\n')
    if fault=='binary':
        binary.write_bytes(b'imposter')
        managed.write_bytes(base.replace(sha(source).encode(),sha(b'imposter').encode()))
    if fault=='archive': managed.write_bytes(base.replace(sha(b'oldarchive').encode(),b'0'*64))
    if fault=='privileged': (proc/'status').write_text('Uid: 0\nNoNewPrivs: 1\nCapEff: 0\n')
    if fault=='caps': (proc/'status').write_text('Uid: 61001\nNoNewPrivs: 1\nCapEff: 1\n')
    if fault=='credentials': (proc/'cwd/server.json').write_text('{}')
    if fault=='unit': unit.write_text('other')
    if fault=='enablement': enabled.unlink()
    if fault=='overrides': Path(str(unit)+'.d').mkdir()
    if fault=='perms': managed.chmod(0o644)
    if fault=='link': os.link(binary,folder/'other')
    if fault=='extra': (state/'unowned').touch()
    if fault=='wrongproc':
        (proc/'exe').unlink()
        (proc/'exe').write_bytes(source)
    if fault=='notrunning': (folder/'active').unlink()
    if fault=='port': (proc/'net/udp').write_text('header\n0: 00000000:20FB 0000:0000 0A - - - - - 100\n')
    if fault=='busy': (state/'.upgrade-stage').write_bytes(b'foreign')
    if fault=='lock':
        import fcntl
        lock=os.open(home,os.O_RDONLY|os.O_DIRECTORY)
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    run(error=True)
    if fault=='lock': os.close(lock)
    assert actions()==[],(fault,actions())
print('Pin, account, policy, state, process, listener, permission, lock and drift checks passed')

reset()
run('concurrent',error=True)
assert actions()==['download'] and binary.read_bytes()==oldbin and (state/'extra').exists()
for fault in ('download','archive','exe','write','restart','autorestart','udp','manifest','rollback'):
    reset()
    if fault=='archive': (folder/'candidate.tar.gz').write_bytes(b'bad')
    if fault=='exe': flags['bin_arm64']='0'*64
    msg=run(fault,error=True)
    if fault=='rollback':
        assert 'Rollback incomplete' in msg
        run(upgrade_gateway='false',error=True)
        assert 'Recovered' in run(error=True)
    stable()
    if fault in ('download','archive','exe','write'): assert actions()==['download']
    print('Rollback',fault,actions())

for fault in ('crash-backup','crash-replaced','crash-running','crash-committed','crash-stop','crash-restore','crash-restore-link'):
    reset()
    run(fault,crash=True)
    before=actions()
    run(upgrade_gateway='false',error=True)
    run(gateway_pin='0'*64,error=True)
    assert before==actions()
    if fault=='crash-committed':
        run()
    else:
        assert 'Recovered' in run(error=True)
        stable()
        run()
    stable(True)
    print('Interrupted recovery',fault,actions())
reset()
run('crash-replaced',crash=True)
backup=next(p for p in state.iterdir() if p.name.startswith('.upgrade-'))
backup.write_bytes(b'forged rollback')
run(error=True)
assert actions()==['download'] and binary.read_bytes()==target
print(calls,'isolated installer invocations passed')
