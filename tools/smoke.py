"""Exercise the actual binaries with temporary pins and loopback sockets."""
import json
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
import time

bin_dir = Path(sys.argv[1]).resolve()
cli = bin_dir / "continuity"
core = bin_dir / "continuity-core"


def managed(directory, client):
    parent, child = socket.socketpair(type=socket.SOCK_DGRAM)
    with parent, child:
        # Pass a real control socket on descriptor 3 without touching a TUN.
        args = ["sh", "-c", 'exec 3<&"$1"; exec "$2" --managed-flows',
                "smoke", str(child.fileno()), core]
        p = subprocess.Popen(args, cwd=directory, pass_fds=(child.fileno(),),
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            ready = "continuity-ready-v2"
            prepare = f"prepare lo0 {socket.if_nametoindex('lo0')} 127.0.0.1"
            for command, expected in (
                (json.dumps(dict(client, interface="lo0")), ready),
                ("check", ready),
                (prepare, "continuity-prepared-v1"),
                ("abort", "continuity-aborted-v1"),
                ("commit", "continuity-rejected-v1"),
                ("check", ready),
                (prepare, "continuity-prepared-v1"),
                ("commit", "continuity-committed-v1"),
                ("check", ready),
            ):
                print(command, file=p.stdin, flush=True)
                if not select.select([p.stdout], [], [], 10)[0]:
                    raise TimeoutError("core readiness timed out")
                if p.stdout.readline().strip() != expected:
                    raise RuntimeError("core did not verify the gateway")
            p.stdin.close()
            if p.wait(timeout=5):
                raise RuntimeError("core exited with an error")
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()


def smoke(directory):
    for name in ("gateway", "device", "unpaired"):
        subprocess.run([cli, "identity", name, "127.0.0.1"], cwd=directory,
                       stdout=subprocess.DEVNULL, check=True)
    with socket.socket(type=socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        endpoint = sock.getsockname()
        addr = f"{endpoint[0]}:{endpoint[1]}"
    server = dict(listen=addr, identity="gateway",
                  devices=[dict(certificate="device.pem", udp=True, tcp_ports="8443")])
    client = dict(remote=addr, identity="device", server_certificate="gateway.pem",
                  udp=True, extended_ports=True)
    (directory / "gateway.json").write_text(json.dumps(server))
    p = subprocess.Popen([cli, "serve", "gateway.json"], cwd=directory)
    try:
        # Popen returns before the gateway has opened its listener. Wait for
        # TCP readiness without retrying any of the authentication checks.
        deadline = time.monotonic() + 5
        while True:
            try:
                with socket.create_connection(endpoint, timeout=1):
                    break
            except ConnectionRefusedError:
                if p.poll() is not None or time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)

        def check(config, expected):
            (directory / "client.json").write_text(json.dumps(config))
            result = subprocess.run([cli, "check", "client.json"], cwd=directory,
                                    timeout=10, capture_output=True, text=True)
            if expected != (result.returncode == 0) or result.returncode < 0:
                raise RuntimeError(f"unexpected check result {result.returncode} {result.stderr}")

        check(client, True)
        check(dict(client, identity="unpaired"), False)
        check(dict(client, server_certificate="unpaired.pem"), False)
        check(dict(client, session=True), False)
        check(client, True)
        if sys.platform == "darwin":
            managed(directory, client)
    finally:
        p.terminate()
        try:
            if p.wait(timeout=5):
                raise RuntimeError("gateway exited with an error")
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
            raise


with tempfile.TemporaryDirectory() as tmp:
    smoke(Path(tmp))
print("Flow loopback checks passed")
