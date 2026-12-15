# Manual setup with Celare 0.3.0

For one Mac and a Linux VPS, [pair over SSH](INSTALL.md) to skip these steps.

Use a Linux gateway you administer and a Mac running macOS 14 or later.
The gateway accepts one certificate per device and the Mac pins the
gateway certificate. Keep an independent way to reach the gateway
while you test. The example authorizes public TCP 80/443 and UDP 443.
See [device port grants](GATEWAY.md#device-port-grants) for additional ports.

## 1. Verify the downloads

Download the [release](https://github.com/Mergemat/continuity/releases/tag/v0.1.0)
archive for each machine and `checksums.txt` into a fresh directory.
On Linux choose `linux-amd64` for x86_64 or `linux-arm64` for aarch64.
On the Mac choose `macos-universal`.

Run these commands on each machine, replacing the target on Linux.
Stop if either checksum check fails. The checksums and downloads come
from the same GitHub release. macOS executables have local ad hoc
signatures and have not been notarized by Apple.

```sh
target=macos-universal
archive="continuity-0.1.0-$target.tar.gz"
grep -F "  $archive" checksums.txt | shasum -a 256 -c - &&
  mkdir unpacked && tar -xzf "$archive" -C unpacked &&
  cd unpacked && shasum -a 256 -c SHA256SUMS &&
  ./continuity --version
```

For Linux without `shasum`, use `sha256sum -c` in place of both
`shasum -a 256 -c` commands. Continue from `unpacked` on each machine.

## 2. Create identities

Replace `192.0.2.10` with the actual gateway IP everywhere. The server
must be able to bind this address on the selected TCP and UDP port.
Run the gateway as an unprivileged account. On Linux run

```sh
umask 077
mkdir -m 700 state
./continuity keygen -id state/gateway -ips 192.0.2.10 -days 90
```

On the Mac, as the person who runs Celare, run

```sh
umask 077
device="$HOME/.config/celare/continuity/laptop"
mkdir -p "$device"
chmod 700 "$device"
./continuity keygen -id "$device/device" -days 90
```

Each command prints a SHA-256 certificate fingerprint. Use a trusted
channel to transfer **only the public certificates**.

| From | To |
| --- | --- |
| Linux `state/gateway.pem` | Mac `$device/gateway.pem` |
| Mac `$device/device.pem` | Linux `state/device.pem` |

Keep each `.key` where it was generated. On the receiving machine run
`openssl x509 -in FILE.pem -noout -fingerprint -sha256` with the received
path. Compare with the original fingerprint, ignoring colons and case.
Stop on a mismatch.

## 3. Run the Linux gateway

Inside the same Linux directory, save this as `state/server.json`.

```json
{
  "listen": "192.0.2.10:8443",
  "identity": "state/gateway",
  "devices": [
    {"certificate": "state/device.pem", "web": true, "udp": true, "limit": 12}
  ]
}
```

Run `./continuity serve state/server.json` from `unpacked`. Paths in
the JSON are relative to the working directory. Keep the process
running. Check that the device can reach both TCP and UDP on 8443.
For a second address see [dual-stack setup](GATEWAY.md#configure-separate-machines).

## 4. Connect the Mac

Install [Celare](https://github.com/Mergemat/celare/releases/tag/v0.3.0)
or update its Homebrew cask. Run `celare version` and
`celare service status`. The app, CLI and service should agree on the
version. Use `celare service install` if the service needs updating.
Replacing a running service can interrupt a tunnel.

Verify the core and install it in the protected helper directory.
The service runs the packet process as the device owner. Celare manages
the network routes and DNS. Keep the core installed separately from
the app.

```sh
codesign --verify --strict --all-architectures ./continuity-core &&
  ./continuity-core --version &&
  sudo install -o root -g wheel -m 0755 ./continuity-core /Library/PrivilegedHelperTools/continuity-core
```

For a **new** dedicated installation, use `celare config init --continuity`
before the first import. For an existing installation review
[Celare's requirements](https://github.com/Mergemat/celare/blob/v0.3.0/docs/continuity.md#first-use-with-celare-030)
first. Split rules, including the default local-network exception, are
incompatible. Avoid changing rules that other profiles depend on.

```sh
celare nodes add 'continuity://laptop@192.0.2.10:8443?udp=1&stream=1#Lab'
celare nodes test Lab --json
```

Check that `data.results[0].ok` is true. This isolated test leaves your
active route in place. The next command **changes the active tunnel**
and gives you a minute to confirm it.

```sh
celare connect Lab --confirm 60s --probe https://www.gstatic.com/generate_204
```

Verify the applications you need, then run `celare confirm <id>` using the
returned ID. For rollback, run `celare revert <id>` or allow the deadline
to expire. There is no kill switch. Keep a recovery path while testing.

## Maintenance

The examples select 90 days. Omitting `-days` gives seven days. Check both
certificate expiry dates with `openssl x509 -in FILE.pem -noout -enddate`.
Before expiry, generate replacements under new prefixes, exchange and
verify their public pins, then update both sides during a planned restart.
Key generation refuses to overwrite existing files.

Use `celare status --json` to inspect recent counts under
`data.system.continuity`. The [gateway diagnostics](GATEWAY.md#gateway-udp-timing-logs)
can help separate socket drops from end-to-end delivery issues.
