# Build and test Continuity

[Quick setup](INSTALL.md) · [Manual setup](MANUAL.md) · [Protocol](EXCHANGE.md) · [Gateway](GATEWAY.md) · [Packet core](PACKET.md)

Continuity keeps interactive streams open across transport interruptions. [Exchange v2](EXCHANGE.md) combines retryable uploads
with resumable downloads over HTTP/3 and HTTP/2. The older v1 protocol uses
paired TLS connections and a replay window.

The library has no dependency on a particular VPN client, server operator,
account or network. The HTTP/3 adapter uses quic-go. The
[gateway and client](GATEWAY.md) carry concurrent TCP sessions for
individually authorized devices. Optional [UDP on port 443](GATEWAY.md#optional-udp)
can [switch between IPv4 and IPv6](GATEWAY.md#udp-recovery) while
retaining the gateway's destination sockets. The optional
[macOS local bridge](GATEWAY.md#local-tls-bridge-on-macos) exposes
a pinned TLS endpoint to desktop clients. The separate
`continuity-check` command provides a single-use echo test for measurements.
The [native macOS packet core](PACKET.md) accepts an inherited IP device
and can send DNS over HTTPS through Exchange. It multiplexes UDP flows
and supports [per-device port grants](GATEWAY.md#device-port-grants).
UDP profiles can request [selective repeats](GATEWAY.md#selective-udp-recovery),
[reply repair](GATEWAY.md#optional-udp-reply-repair)
or [ordered delivery](GATEWAY.md#ordered-udp-delivery) with recovery
between HTTP/3 and HTTP/2. Multiple TCP
uploads share [one allowance](EXCHANGE.md#upload-pacing) on the uplink.
These commands run in the
foreground and leave system routes to the parent application.

The packet integration is experimental. The parent client handles system
routing. A process restart ends its sessions. This release has no kill
switch, traffic concealment guarantee or independent security review.
Keep a separate recovery path during live testing.

## Managed upgrade tests

`go test -race ./internal/setup` covers the installer and interrupted upgrades
with simulated services. On the two hosted Ubuntu runners,
`tools/release/test-gateway.sh` runs systemd on an isolated loopback address.
It tests a candidate without listeners, rollback, a working upgrade and a retry.
It verifies both authenticated transports across the transitions. The same
job creates a fresh dual-stack gateway. It checks IPv4 and IPv6 over both
transports and confirms that repeating setup keeps the same process and
receipt. The source
fixtures are local builds with version labels and test-only pins. For tests
with actual earlier release bytes, set `CONTINUITY_TEST_RELEASES` to a directory
containing `download-ct21`, `download-ct22`, `download-ct23`, `download-ct24`
and `download-ct26` with the corresponding Linux release archives. Set `CONTINUITY_TEST_TARGETS` to the folder containing
`continuity-linux-amd64` and `continuity-linux-arm64` for the new candidate.

## Try it locally

Use the Go version in `go.mod`. From this repository run

```sh
make test
make build
mkdir -p .local
bin=./dist/continuity-check
"$bin" -mode keygen -id .local/client
"$bin" -mode keygen -id .local/server
"$bin" -mode serve -id .local/server -peer .local/client.pem
```

In a second terminal, from the same repository, run

```sh
./dist/continuity-check -mode check -id .local/client -peer .local/server.pem -mib 8 -cut
```

The example uses two loopback sockets. Start the server again for each
trial. Key generation refuses to overwrite an identity. Keep the `.key`
files private. Test certificates expire after seven days.

The client first checks a one-byte echo. With `-cut` it then closes the
primary connection. It sends the requested amount of random data and
checks the length and SHA-256 of the echo. A successful response reports
`verifiedBytes`, `initialEchoMs`, `transferMs` and `echoMbps`. The last
metric counts the payload once even though it travels both ways. TLS
setup is excluded from the throughput interval. Timestamps have millisecond resolution.

## Exchange v2

Use the same test identities as above. In the first terminal run

```sh
./dist/continuity-check -mode serve -v2 -id .local/server -peer .local/client.pem
```

Then run this from the repository in the second terminal

```sh
./dist/continuity-check -mode check -v2 -id .local/client -peer .local/server.pem -mib 8 -cut
```

The first verified response wins the initial race. The `-primary` address
is HTTP/3 over UDP. The `-standby` address is HTTP/2 over TCP. They can
share a port number in v2. Use the same mapping at both ends. Repeat
without `-cut` for an uninterrupted trial. The v2 client accepts
`-interface` on macOS and requires a request timeout above two seconds.
The flags `-h2`, `-pad` and `-fallback-ip` apply only to v1.

To exercise IPv4 and IPv6 together, add `-alternate '[::1]:18443'` to
both commands and replace `-cut` with `-cut-address`. The
[dual-address test](EXCHANGE.md#dual-address-test) checks migration to
another IP of the same server.

Compatible peers use a continuous response by default. The output field
`streaming` confirms negotiation. Repeat with `-blocks` on the checking
side to compare with the original v2 block mode. The
[latency harness](EXCHANGE.md#repeatable-loopback-comparison) runs the
gateway and client over a delayed loopback TCP connection.

See [the wire protocol, retry rules and limitations](EXCHANGE.md) for
implementation details. The remaining transport examples refer to v1.

## Streaming HTTP/2

Add `-h2` to both commands for the HTTP/2 transport. It uses one
bidirectional POST per TLS connection. Both peers must negotiate h2 and
verify the pinned identities as before. There is no HTTP/1 or cleartext
fallback. Pairing and replay work across the two POST streams. Test with
and without `-cut`. Adding `-pad` on both ends enables message padding.

This experiment carries one interactive byte stream. It does not implement
MASQUE, HTTP/3 or a system VPN. A streaming POST with mutual TLS has
different traffic patterns from ordinary page loads. Using HTTP/2 provides
no guarantee against traffic classification or blocking.

## Test on two hosts

1. Run `make linux` for static Linux amd64 and arm64 binaries. Choose the
   appropriate architecture. The same binary provides both roles.
2. Generate each identity on the host where it will stay. On the server
   supply the IPs the client will dial, for example
   `-mode keygen -id server -ips 192.0.2.1,2001:db8::1`. Replace these
   documentation addresses with the actual endpoints. The default
   certificate covers loopback only. Exchange only
   the public `.pem` certificates using an authenticated channel. Compare
   the fingerprint printed by keygen with the received certificate
   using `openssl x509 -in peer.pem -noout -fingerprint -sha256`.
3. Use a private test network or restrict the two listeners to the test
   client. Run `-mode serve` on one host and `-mode check` on the other.
   Pass `-primary IP:port` and `-standby IP:port` in the same order.
   Enclose IPv6 literals in brackets, for example `[::1]:18444`.
   The server binds those addresses and the client dials them. The server
   accepts one pair per run. A failed handshake can end a run.
4. Both paths must work at startup. Test an uninterrupted run and then a
   run with `-cut`. The default path progress timeout is five seconds and
   the default whole-run limit is 90 seconds. Set `-limit` high enough
   for the slowest transfer. A hard close exercises immediate failover.
   Automated tests separately simulate silent loss and missing ACKs.

Two ports on one address share the same IP failure. To test address loss
use independently reachable paths to the same running receiver. A second
unrelated server has no access to the receiver's live stream state.

### Mixed IPv4 and IPv6 trials

With `-fallback-ip` on the check client, a path using the other IP family
gets up to 1.5 seconds to establish TCP. A failed TCP connection gets one
retry on the fallback IP at the same port. Both server ports must be
distinct. Make sure the retry port listens on the fallback address and
the server certificate covers it. A TLS or protocol error terminates
setup. The fallback is optional and applies only at startup.

The fields `primaryFamily` and `standbyFamily` report the actual sockets.
Check these before inferring that a trial exercised two different IP
families. The reported initial echo includes the HTTP/2 exchange when
enabled. The transfer rate excludes setup.

On macOS the check client can explicitly select a network interface
with `-interface NAME`. This can send the test **outside the current VPN**
and expose the interface's public address to the test host. It affects
only these test sockets. The default uses normal OS routing. Other
platforms reject an explicit interface.

## Metadata and traffic cost

The check client dials literal IPs. It validates each address against
the pinned server certificate. This avoids a hostname lookup and omits
the TLS server name extension. Older DNS-only server certificates need
replacement. Generate a new server identity under a new prefix and
distribute its public certificate through the trusted channel.

Add `-pad` to both `serve` and `check` to try message padding. Go callers
set `Pair.Padding` before calling `Bridge`. Padding is off by default.
It groups nearby lengths, adding 1 to 255 bytes per proof, data frame,
half-close or acknowledgement. Small messages can cost many times their
original size. The option adds no deliberate delay or idle traffic.

Observers still see IP addresses, ports, connection timing, traffic
volume, parts of the TLS handshake and record lengths. The lack of SNI,
paired connections and the padding distribution can themselves be
distinctive. No tests establish resistance to network classification or
blocking. An IP block can still prevent either handshake.

## Integration boundary

The application selects and authenticates connections before passing an
ordered `Pair` and a local `Endpoint` to `Bridge`. The application owns
credential provisioning, authorization, network selection and routing.
Keep private profiles and policy outside the library. No default server
or platform-specific configuration is required.

See [the wire format and failure model](PROTOCOL.md) for details.

## Building a release

Use Go 1.27.5 and the macOS command-line tools. Download and verify
modules with `go mod download` and `go mod verify`. Run `make test`,
`make release VERSION=0.2.7` and `sh tools/release/verify.sh 0.2.7 dist`.
Each executable reports the release version and exact commit with
`--version`. To refresh dependency notices after a dependency update,
run `python3 tools/release/notices.py > THIRD_PARTY_NOTICES`.

CI runs the race detector on macOS and on Linux amd64 and arm64.
On disposable Ubuntu runners it builds a local archive, provisions an isolated
systemd service on loopback, checks both HTTP transports and retries the pairing.
The Mac job exercises a pinned Celare revision. To run the profile tests locally,
set `CONTINUITY_CELARE_BINARY` to the absolute path of a trusted Celare 0.3.1+
executable and run `go test -count=1 -run TestCelareCLIIntegration ./internal/setup`.
Tests use a temporary home and a separate socket.

`make build` supports `continuity setup root@192.0.2.10 --dry-run`.
Live setup requires a release binary. The Mac CLI embeds SHA-256 digests for
the signed universal Mac core, both Linux archives and their gateway executables.
The release verifier checks all five values in each architecture of the CLI.
Both installers verify their own files. Rebuilding the Mac CLI alone cannot
recreate these pins.

Before tagging a stable release, review the pairing format, pin each
supported previous gateway archive and executable, and advance both
`upgradeRelease` in `internal/setup/upgrade.go` and `target_release`
in `internal/setup/remote.sh`. Update the upgrade fixtures. Commit these
changes and `docs/releases/vX.Y.Z.md` on main. Run the exact release
build and verifier above from that commit before pushing `vX.Y.Z`.
Use `VERSION=0.0.0-ci` for a local packaging test without a release. The release job repeats CI and verifies the three archives
before publishing them with SHA-256 checksums. To update the Homebrew formula,
check out the tag and use the actual published archives.

```sh
version=0.2.7
out=$(mktemp -d)
gh release download "v$version" --repo Mergemat/continuity --dir "$out" &&
  sh tools/release/verify.sh "$version" "$out" &&
  sh tools/release/homebrew.sh "$version" "$out" > "$out/continuity.rb" &&
  ruby -c "$out/continuity.rb"
```

Review the generated formula and place it in `Formula/continuity.rb` in
[the tap](https://github.com/Mergemat/homebrew-tap).

## License

Continuity is available under the [GNU General Public License, version 3
or later](LICENSE) (`GPL-3.0-or-later`). See [third-party notices](THIRD_PARTY_NOTICES)
for the bundled dependency licenses.
