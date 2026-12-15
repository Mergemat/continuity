"""Run the CLI pair on loopback with delayed TCP, isolated from system routes."""
import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

HOST = "127.0.0.1"


def port(server):
    return server.sockets[0].getsockname()[1]


def free_port():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


async def delayed(reader, writer, seconds):
    queue = asyncio.Queue(maxsize=256)

    async def read():
        while True:
            data = await reader.read(65536)
            await queue.put((time.monotonic() + seconds, data))
            if not data:
                break

    task = asyncio.create_task(read())
    try:
        while True:
            due, data = await queue.get()
            await asyncio.sleep(max(0, due - time.monotonic()))
            if not data:
                writer.write_eof()
                return
            writer.write(data)
            await writer.drain()
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


async def run(binary, options, payload):
    active = set()
    upstream = free_port()
    delay = options.rtt / 2000
    expected = hashlib.sha256(payload).digest()

    async def proxy(client, cw):
        active.add(asyncio.current_task())
        try:
            server, sw = await asyncio.open_connection(HOST, upstream)
            try:
                await asyncio.gather(delayed(client, sw, delay), delayed(server, cw, delay))
            finally:
                sw.close()
        except ConnectionError:
            pass
        finally:
            cw.close()
            active.discard(asyncio.current_task())

    async def service(reader, writer):
        try:
            op = await reader.readexactly(1)
            if op == b'D':
                for off in range(0, len(payload), options.fragment):
                    writer.write(payload[off:off+options.fragment])
                    await writer.drain()
                    await asyncio.sleep(options.gap_ms / 1000)
            elif op == b'U':
                writer.write(hashlib.sha256(await reader.read()).digest())
            else:
                writer.write(b'!')
            await writer.drain()
        finally:
            writer.close()

    with tempfile.TemporaryDirectory() as tmp:
        for name in ('client', 'server'):
            subprocess.run([binary, 'keygen', '-id', name], check=True,
                           cwd=tmp, stdout=subprocess.DEVNULL)
        async with await asyncio.start_server(service, HOST, 0) as src, \
                   await asyncio.start_server(proxy, HOST, 0) as bridge:
            local = free_port()
            config = {
                'serve': dict(listen=f'{HOST}:{upstream}', identity='server',
                              devices=[dict(certificate='client.pem', upstream=f'{HOST}:{port(src)}')]),
                'connect': dict(listen=f'{HOST}:{local}', remote=f'{HOST}:{port(bridge)}',
                                identity='client', server_certificate='server.pem', stats=True,
                                **({"queue_start": True} if options.queue else {}))
            }
            children = []
            try:
                for cmd, cfg in config.items():
                    Path(tmp, cmd).write_text(json.dumps(cfg))
                    child = await asyncio.create_subprocess_exec(
                        binary, cmd, cmd, cwd=tmp, stderr=asyncio.subprocess.PIPE)
                    children.append(child)
                    await asyncio.sleep(.2)
                    if child.returncode is not None:
                        raise RuntimeError(await child.stderr.read())
                for op in 'W' + 'PDU' * options.rounds:
                    start = time.monotonic()
                    reader, writer = await asyncio.open_connection(HOST, local)
                    try:
                        writer.write(op.encode())
                        if op == 'U':
                            for off in range(0, len(payload), options.fragment):
                                writer.write(payload[off:off+options.fragment])
                                await writer.drain()
                                await asyncio.sleep(options.gap_ms / 1000)
                        writer.write_eof()
                        data = await asyncio.wait_for(reader.read(), 60)
                        elapsed = round((time.monotonic() - start) * 1000, 2)
                        want = {'D': payload, 'U': expected}.get(op, b'!')
                        if data != want:
                            raise RuntimeError(f'{op} integrity failure ({len(data)} bytes)')
                        stats = json.loads(await asyncio.wait_for(child.stderr.readline(), 8))
                        if not stats['ok'] or stats['lastPath'] != 'h2':
                            raise RuntimeError(stats)
                        print(json.dumps(dict(binary=Path(binary).name, op=op,
                              elapsedMs=elapsed, size=len(payload), rttMs=options.rtt,
                              fragment=options.fragment, gapMs=options.gap_ms,
                              **stats)), flush=True)
                    finally:
                        writer.close()
            finally:
                for proc in children:
                    if proc.returncode is None:
                        proc.terminate()
                    await asyncio.wait_for(proc.wait(), 5)
                for task in list(active):
                    task.cancel()
                await asyncio.gather(*active, return_exceptions=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', nargs='+', type=Path)
    parser.add_argument('--queue', action='store_true', help='enable combined opening on repeated sessions')
    parser.add_argument('--rounds', type=int, default=3)
    parser.add_argument('--size', type=int, default=524288)
    parser.add_argument('--rtt', type=float, default=60)
    parser.add_argument('--fragment', type=int, default=4096)
    parser.add_argument('--gap-ms', type=float, default=1)
    opts = parser.parse_args()
    block = os.urandom(opts.size)
    for path in opts.binary:
        asyncio.run(run(str(path.resolve()), opts, block))
