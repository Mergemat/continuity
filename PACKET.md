# Native packet core for macOS

`continuity-core` is a foreground process for a trusted host application.
The parent supplies a packet device or a private flow channel and handles routes,
system DNS and recovery after exit. The core does not install or edit them.
The packet stack uses gVisor. Exchange owns the remote sessions, retry
policy, replay window, acknowledgements and path selection. The transport
uses TLS and HTTP/2 or HTTP/3. There is no local proxy listener.

## One connection

Set `"session": true` in the packet core configuration to opt into
[Session](SESSION.md). It multiplexes proxied TCP, UDP and tunnel DNS
over a pinned HTTP/2 connection. It requires a matching gateway and
cannot be combined with queued starts, a slow-download threshold,
UDP repair or selective retries. The UDP stream setting is retained
for use when returning to Exchange. The Exchange handoff and automatic
path selection sections below apply when Session is disabled.

## Shared routing on macOS

With shared rules, Celare 0.4.0 owns the TUN and applies the same rule table
it uses for its other profiles. Only proxy flows reach `continuity-core --managed-flows`.
The core runs as the device owner, checks the authenticated gateway grant and
sizes its connection budget at startup. It has no direct fallback.

The parent sends the same JSON line and lifetime commands as `--managed`.
Descriptor 3 is a private connected Unix datagram socket pair. Each request
carries one connected socket descriptor via SCM_RIGHTS and a binary header
with version 1, IP protocol 6 or 17, a big-endian 16-bit port and four or
sixteen address bytes. TCP uses a stream socket pair and UDP uses a datagram
pair. The first byte on the new channel is 1 for local admission or 0 for
a denied flow. Admission does not confirm the remote destination is reachable.
Malformed requests may close without a reply. No port is opened on localhost.
The original packet mode remains available without shared rules.

## Parent contract

Run `continuity-core CONFIG.json` with a connected datagram descriptor
inherited as fd 3. Each datagram contains a 32-bit big-endian Darwin
address family followed by one IPv4 or IPv6 packet, MTU 1500. The process
sets nonblocking mode on that descriptor. Give it exclusive use of the
device. Send SIGTERM and wait for exit to stop it. The parent must handle
unexpected exit and network changes. There is no automatic route rollback
or kill switch in the child. Process startup alone does not establish
gateway reachability.

Use the [gateway setup](GATEWAY.md) with a device authorized for web
access. An example with documentation addresses follows. Replace the
remote address and the uplink name for the test network.

```json
{
  "interface": "en0",
  "identity": ".local/device",
  "server_certificate": ".local/gateway.pem",
  "remote": "192.0.2.10:443",
  "alternate_remote": "[2001:db8::10]:443",
  "limit": 12,
  "udp": true,
  "stats": true
}
```

The alternate address is optional and must reach the same gateway process
with a matching certificate. The interface is the physical uplink. The
core accepts TCP to public IPs on 80 and 443 by default. UDP to public IPs on 443
requires permission at both ends. Default UDP flows on a given gateway
address share one HTTP/3 connection within this instance. Each flow keeps
a separate request stream, destination socket, quota slot and recovery
state. A connection failure can affect all streams on it. Each resumable
flow can reattach independently, including when only one gateway address
is configured. A single address cannot survive loss of that address.
The core [selects a reachable address](GATEWAY.md#udp-startup) before
opening a session and remembers successful attachments within this pool.
If one IP stops responding just after authorization, a dual-stack client can
[check both routes again](GATEWAY.md#ordered-udp-delivery) before retrying
an ordered UDP opening. The check never sends an application packet.
Packets sent during an interruption can be lost.
The two managed modes size the flow budget from the Mac at startup.
Standalone configurations still default to 12. An explicit `limit` of 1 to
1,024 overrides this choice. The gateway [checks its own budget](GATEWAY.md#connection-capacity)
for TCP, UDP and proxied DNS. Unsupported destinations have no direct forwarding path.
The host can still send traffic outside the device if routing is incomplete.

For managed TCP/443, the core can [combine the first write](EXCHANGE.md#combined-opening)
with a verified opening. It waits up to 2 ms for local bytes. A partial TLS
ClientHello can use another 3 ms. With no data, it opens the stream normally.
On a compatible HTTP/3 gateway, the first two sequential TCP/443 flows
can reuse the verified connection for up to three seconds after the check.
A fast, uninterrupted download can [extend reuse for one more flow](EXCHANGE.md#combined-opening).
Starting UDP ends that opportunity. Other flows retain their normal
path selection and admission checks.
Standalone profiles opt in with `queue_start` and allow up to 40 ms.

In automatic mode, both transports start together. A managed TCP flow can
give HTTP/2 up to 350 ms to finish an opening after a successful HTTP/3
response. It skips this wait on a known HTTP/3-only path. Recent small
HTTP/3 responses, stalls and measured bulk rates affect later choices.
This can help repeat connections and cost time on the first request when
only HTTP/3 works. A cold backup path can also take longer to activate.

Leaving `slow_download_kbps` at
zero selects [automatic rate comparison](GATEWAY.md#slow-transfers)
on pooled streams. A positive value sets a manual threshold.
With `stats` enabled, completed sessions emit JSON on standard error.
The counters describe local handling and retries. They do not measure
delivery to the final application.

With UDP enabled, `"udp_retry": true` requests experimental
[selective repeats](GATEWAY.md#selective-udp-recovery) on HTTP/3.
It requires explicit gateway support even in standalone mode.
Packets go through as soon as they arrive. A repeat may cost an
additional round trip. The default is off. Choose at most one of
`udp_retry`, `udp_repair` and `udp_stream`.

With UDP enabled, `"udp_repair": true` opts into
[recovery of missing UDP replies](GATEWAY.md#optional-udp-reply-repair)
when the gateway supports it. This costs additional bandwidth and
defaults to off.

With UDP enabled, `"udp_stream": true` selects
[ordered delivery](GATEWAY.md#ordered-udp-delivery) in both directions.
The core requires an authenticated packet check even in standalone
mode. It gives HTTP/3 a 150 ms head start and accepts HTTP/2 when
that returns a matching grant first. A session can change carriers
while keeping its destination socket. A lost record can hold up later
traffic on that flow. HTTP/2 can also delay other flows sharing the TCP
connection. The destination leg is still ordinary UDP.
This option defaults to off and cannot be combined with repair.

Multiple TCP sessions share an [upload allowance](EXCHANGE.md#upload-pacing).
With statistics enabled, `maxUploadQueueMs` separates waiting for
that allowance from time spent on network requests. UDP summaries
report `udpRetry`, `udpRepair` and `udpStream` for the negotiated delivery mode.
`udpStreamH2` is true if any ordered attachment used HTTP/2.

For a selective flow, `retryRequested` counts individual missing replies
requested by this client, `retryReceived` counts first deliveries from
repeats and `retrySent` counts repeated outbound packets. The counters
cover all attachments in the completed flow. `retryExtraBytes` counts
extra bytes sent by the client in original headers, requests, burst
markers and repeats before fragmentation and QUIC framing. It excludes
the gateway’s outbound overhead and can include a failed original send.

### UDP delay and loss diagnostics

When statistics are enabled, a completed native UDP flow has three
independent timing signals, in milliseconds.

* `maxUDPQueueWaitMs` is the longest observed wait from the local
  endpoint receiving a datagram to a successful read by the core. It
  includes time spent opening the association. Packets never read have
  no timing sample.
* `maxUDPSendWaitMs` measures a single submission to the transport.
  `udpSlowSends` counts submissions that took at least 100 ms.
* `maxQUICSmoothedRTTMs` is the highest sampled smoothed round-trip time
  of the underlying HTTP/3 connection during ordinary activity checks.
  Connections can be shared across flows and the estimator may include
  earlier samples. Pure HTTP/2 flows and estimates below 1 ms omit it.
  Sampling adds no probes and can miss brief peaks.

These maxima can occur at different times. Adding them cannot predict
application latency. None measures the gateway-to-destination leg.

`udpIngressReceived` counts arrivals at the native UDP endpoint,
including `udpIngressDropped` (receive-buffer overflow) and
`udpIngressClosed` (closed receiver). `udpIngressRead` counts successful
reads. `udpIngressPending` estimates unread packets at shutdown by
subtracting the last three counts from arrivals and clamping at zero.
`localDrops` includes later submission and local reply failures.
An arrival discarded before this endpoint is outside these counters.
See [queue trials](tools/packet-lab/QUEUES.md) for the measurement limits.

## Additional ports

Set `"extended_ports": true` to request the gateway's
[device port grants](GATEWAY.md#device-port-grants). This also requires
an authenticated preflight in standalone mode. The client sends
`Continuity-Ports: 1` on the packet check. A supporting server echoes it
and returns `Continuity-TCP-Ports` and/or `Continuity-UDP-Ports`. The
UDP list requires `"udp": true` on both ends. Missing, conflicting or
malformed grants fail startup. The check after a route change must
return the same lists. A legacy client keeps the default ports.

Port 53 remains reserved for the virtual DNS service. ICMP and other
IP protocols are unsupported.

## Testing a route

[Packet lab](tools/packet-lab/README.md) exercises an isolated core and
a temporary gateway with random data and a separate key pair. Its
[route trials](tools/packet-lab/RESULTS.md) include unsuccessful runs.
The opt-in remote test is separate from the local suite below.

On Darwin a full datagram queue may return `ENOBUFS`. The device retries
only zero-byte writes for up to 250 ms. Short writes and persistent
errors propagate to the supervisor. Test both a 90 ms receiver pause
and a permanently full queue with
`go test -race -run TestDeviceBackpressure ./cmd/continuity-core`.

## UDP setup timing

```sh
CONTINUITY_MEASURE_UDP=1 go test -count=1 -v -run '^TestUDPSetupTime$' ./internal/relay
```

The loopback experiment delays server packets by 40 ms. It alternates
40 fresh connections with 40 new streams on a warm connection and logs
the initial cold start separately. It measures through CONNECT acceptance.
It excludes the application round trip and payload transfer time.

## Optional DNS

Set `dns_https_ip` to a public IP literal for a DNS-over-HTTPS resolver
serving `/dns-query` on 443 with a publicly trusted certificate for
that IP. No resolver is selected by default. The host may direct DNS to
`192.0.2.53` and `2001:db8::53` inside the device. These addresses
accept both UDP and TCP on 53, independently of the external UDP switch.

The inner HTTPS connection goes through Exchange. The resolver sees the
questions. The gateway sees the resolver address. The core never resolves
a bootstrap hostname, follows a redirect or tries a host resolver on
failure. A mismatched question, invalid ID or failed lookup returns
SERVFAIL. Oversized UDP replies request a TCP retry. Only single-question
IN queries of at most 4096 bytes are supported.

## Universal macOS preview

On a Mac, run `make macos` to create
`dist/continuity-macos-universal.tar.gz`. Extract it into a fresh directory
and run `shasum -a 256 -c SHA256SUMS` there. The archive contains
`continuity`, `continuity-check`, `continuity-core` and the checksum file.
The build also leaves the same files under `dist/macos-universal/`.

The commands contain arm64 and x86_64 slices with local ad hoc signatures.
This preview has no Developer ID signature or notarization. The bundled
checksums detect accidental corruption. Building the archive leaves
installed clients, network settings and services unchanged.

## Isolated verification

```sh
make build
CONTINUITY_CORE_BINARY="$PWD/dist/continuity-core" \
  go test -count=30 -run '^Test(Extended|Failover)?PacketProcess$' ./cmd/continuity-core
go test -race -v -run '^Test(NativeDNS|UDPFirstPacket|UDPLostOpeningResponse|UDPLostResumeResponse|UDPSingleReachableRecovery)$' ./internal/relay
```

The process test uses a datagram socket pair in utun framing. A second IP
stack represents the apps. A loopback gateway interrupts a download within
a frame after at least 128 KiB. The test compares all echoed bytes, counts
target connections and checks concurrent UDP flows to the same target.
The failover case supplies an unresponsive primary IPv6 gateway and
checks the first two concurrent UDP replies through IPv4 for every port
pair. Separate tests drop the opening response with a one-session limit
and interrupt a connection when only the alternate family is reachable.
The DNS test uses an isolated TLS trust root and a local resolver fixture.
No test changes system routes, connects to a public target or measures
an ISP link. Physical utun, sleep and wake, changing uplinks, and sustained
real-world performance still require separate validation.

### Local failover measurements

The macOS loopback run on 2026-12-15 used a silent primary and a
responsive alternate. Times below are milliseconds. The ordinary relay
runs used the real QUIC transport and a local echo service. The Celare
runs also used the managed child process and simulated IP device.

| Event | Samples | Median | P95 |
| --- | ---: | ---: | ---: |
| First UDP echo, either primary family silent | 40 | 103.60 | 105.29 |
| Second flow on the same path | 40 | 0.66 | 1.04 |
| Delivery after an explicit connection close with one address reachable | 20 | 103.04 | 104.34 |
| Delivery after loss of the opening response with a one-session quota | 20 | 553.59 | 554.50 |
| Both initial UDP echoes through Celare with silent IPv6 | 20 | 107.53 | 110.29 |
| Both echoes for subsequent pairs through Celare | 60 | 2.08 | 2.98 |

The previous serial opener waited about 3002 ms on each of four
first-echo checks. These timings isolate fallback overhead. The explicit
close case starts at the close signal and excludes detecting a silent
failure. No WAN throughput or ISP filtering was measured. To repeat
the relay series and see per-trial times, run the following command.

```sh
go test -count=20 -v -run '^TestUDP(FirstPacket|LostOpeningResponse|SingleReachableRecovery)$' ./internal/relay
```

## Supervised mode

A supervisor can start `continuity-core --managed` with the same device on
fd 3. Send one compact JSON configuration line on stdin (under 64 KiB)
and leave the pipe open. Only use trusted local configuration. The optional
`dns_link_local` flag also accepts DNS at `169.254.10.1` when a DoH resolver
is configured. All three virtual addresses stay inside the core.

The child starts the packet pumps and sends a mutually authenticated
`HEAD /packet` over the configured transport paths. A gateway grants this
check to a web-enabled device. A request with `Continuity-UDP: 1` also
requires a UDP grant. Success is HTTP 204 with `Continuity-Packet: 1`.
This check allocates no destination sockets or session slots.

By default, wait for `continuity-ready-v1` on stdout before installing routes.
Send a line containing `check` after the route change and expect the same
response. Only one command may be outstanding. Allow a timeout longer
than five seconds. A successful check confirms that at least one bound
path reached the gateway. It does not test the destination, DNS, the
physical packet device or delivery of UDP. Use a separate end-to-end
traffic check before accepting a route change.

The supervisor restores routes and DNS on failure, timeout or child exit.
On shutdown restore system state before closing stdin. EOF stops the
child, including when its supervisor disappears. Older gateways without
the packet capability cannot be used in supervised mode.

### Changing networks

Celare 0.4.4 and later can keep the packet device, routes and DNS in place
while the Mac changes networks. A supervised core with a pinned gateway,
ordered UDP and `CONTINUITY_MANAGED_REBIND=1` signals support with
`continuity-ready-v2` at startup and after a successful `check`.
On a v1 response the supervisor must use the original commands.

Use the same private pipes and one outstanding command at a time. Each
command is one line of up to 96 bytes. No credentials travel over this
channel. Send `prepare en0 6 192.0.2.10` with the actual interface name,
positive decimal index and one canonical IP already in the profile.
Leave out the port. The core validates the interface and checks the
selected address with the original identity and server pin. The gateway
must grant the same TCP and UDP ports within five seconds.

After `continuity-prepared-v1` the original path still serves applications.
Recheck the network. Within ten seconds send `commit` for
`continuity-committed-v1` or `abort` for `continuity-aborted-v1`.
An expired candidate or `continuity-rejected-v1` leaves the active path
in place. If the commit reply is lost the supervisor cannot assume
which interface owns traffic. An unknown command stops the child.

The core publishes the verified transports together and retires the
previous sockets. New flows use the new path. Established streams can
resume with the same session ID and committed offset.

If the new route returns headers and breaks before a complete frame, the
Mac retries it once. If that retry also breaks at the same nonzero offset,
the Mac can request one frame on the other negotiated transport at the
same address and port. It uses the time remaining in the retry deadline
and at most six seconds of the existing wait for a new network. A complete
data frame or clean half-close from the current authenticated route is
required. Denials stop the transfer. A silent retry can exhaust the whole
deadline before the alternate gets a chance.

Ordered UDP can
reattach to its existing gateway socket. Individual packets can be lost.
A connection still opening, an expired gateway session or an app bound
directly to the old interface can fail. There is no kill switch.
