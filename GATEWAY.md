# Continuity gateway and local client

The `continuity` command runs a foreground server or client. It uses
[Exchange v2](EXCHANGE.md) for independent TCP sessions over HTTP/2 and
HTTP/3. Each device has a certificate and one server-side policy. The
server can support a mix of policies. A device gets one of these modes.

* **Fixed TCP service.** All local connections go to the specific
  upstream IP and port configured by the operator, including a service
  listening on the server's loopback address.
* **Web proxy.** The local listener handles SOCKS5 CONNECT for ports
  80 and 443. The server resolves hostnames and connects only to
  validated public unicast addresses. An optional UDP ASSOCIATE mode
  supports public numeric destinations on port 443. BIND is unsupported.

This is an experimental application proxy. It does not change routes,
handle system DNS, intercept UDP, install a privileged helper or integrate
with a system VPN. Apps must explicitly select the local listener. Treat
the machine running the local client as trusted. Any local process with
access to that port can use the device's permissions.

## Try a fixed service locally

Run `make build` in the repository. All commands below use the working
directory containing the repository's Makefile. Choose an empty lab
directory for each set of identities. Private keys stay on the host
where they were created.

```sh
mkdir -p .local/demo/content
printf 'service reached\n' > .local/demo/content/test.txt
./dist/continuity keygen -id .local/demo/server
./dist/continuity keygen -id .local/demo/client
cat > .local/demo/server.json <<'JSON'
{
  "listen": "127.0.0.1:18443",
  "identity": ".local/demo/server",
  "devices": [
    {"certificate": ".local/demo/client.pem", "upstream": "127.0.0.1:18080", "limit": 8}
  ]
}
JSON
cat > .local/demo/client.json <<'JSON'
{
  "listen": "127.0.0.1:18081",
  "remote": "127.0.0.1:18443",
  "identity": ".local/demo/client",
  "server_certificate": ".local/demo/server.pem",
  "stats": true
}
JSON
python3 -m http.server 18080 --bind 127.0.0.1 --directory .local/demo/content
```

In two more terminals start the server and the client respectively.

```sh
./dist/continuity serve .local/demo/server.json
```

```sh
./dist/continuity connect .local/demo/client.json
```

In a fourth terminal run the check. The response should say
`service reached`. Stop each foreground process with Ctrl-C.

```sh
curl -q --noproxy '*' --fail http://127.0.0.1:18081/test.txt
```

## Configure separate machines

1. Use the Linux binary for the server architecture. Run the gateway
   as an unprivileged user with explicit access to its own keys.
   Use a free port reachable over both TCP and UDP. Ensure existing
   port forwarding rules leave it available. The sample listens on
   loopback. For a remote trial choose a specific, reachable server IP.
2. Create the server identity on that host with `keygen -id server
   -ips 192.0.2.1,2001:db8::1`. Replace the example addresses with the
   actual server addresses. Use brackets for IPv6 in the JSON host and
   port strings. The configured client remote must be an IP on the
   certificate. A single remote accepts both transports.
3. Generate a unique device identity on each client. Exchange only
   public `.pem` files over an authenticated channel. Compare the printed
   certificate hashes using `openssl x509 -in peer.pem -noout
   -fingerprint -sha256`. Keep private `.key` files local. The default
   certificate lifetime is seven days. Use `continuity keygen -days 90`
   with the rest of the arguments to choose a lifetime of 1–365 days on
   each device. Renewal requires a new identity, public pin distribution
   and a restart. Check the expiry with `openssl x509 -in peer.pem -noout
   -enddate`.
4. Add a separate entry to the server's `devices` array per device.
   To authorize web access use `{"certificate":"device.pem","web":true}`.
   In that device's client JSON set `"socks": true`. Choose the local
   listener as the browser's SOCKS5 proxy and enable proxy-side DNS.
   Outside this mode, applications can still look up names locally.
   A client cannot replace a fixed upstream with a chosen destination.
5. To revoke access remove the device from the server configuration
   and restart the server. Restarting interrupts all live streams.
   Configuration paths are relative to the process working directory.
   The program never stores credentials in URLs.

## Device port grants

For a device using the [packet core](PACKET.md), optional server-side
lists extend public egress beyond TCP 80/443 and optional UDP 443.
For example, this policy adds two TCP ports and four UDP ports.

```json
{"certificate":"device.pem","web":true,"udp":true,"tcp_ports":"22,8443","udp_ports":"3478-3481","limit":12}
```

Use comma-separated decimal ports or inclusive ranges from 1 to 65535,
with at most 1024 bytes per list. Omit whitespace, leading zeros and
overlapping entries. Port 53 is reserved, including inside ranges.
Both lists require `web`. The UDP list also requires `udp`. These are
destination ports. The gateway still listens on its configured address.

The grant belongs to the device certificate. A custom client with that
identity can exercise the full grant. Issue separate identities for
different privileges. The gateway checks each TCP destination and UDP
packet. Public address checks and session quotas still apply. The
bundled local SOCKS client retains its original port restrictions.

## Use both IP families

For a server with IPv4 and IPv6, generate one server certificate with
both IP addresses. Use the same server process and session table.
Configure the second address explicitly on both sides. For the local
demo, add `"alternate_listen": "[::1]:18443"` to the server JSON and
`"alternate_remote": "[::1]:18443"` to the client JSON. Keep the
original `listen` and `remote` entries. The client still exposes just
one local application socket.

Each address uses its own HTTP/2 and HTTP/3 connection pools. Both
ports must be available on the server for both protocols. The server
binds the complete set before accepting traffic. If one bind fails,
startup fails and any earlier listeners are released. Use specific
addresses of different families, without wildcard or zone identifiers.

For TCP sessions the client races four authenticated requests. This
adds two opening requests and may maintain additional connections.
Whichever succeeds first starts the session. A subsequent network error
can move the data stream onto the second family using the original
destination socket. A certificate missing a configured address cannot
authenticate that path. Two families still share a physical server and
may share upstream routing. This does not protect against server restart
or simultaneous loss of all paths. See the
[dual-address test](EXCHANGE.md#dual-address-test) for verification.

## Local TLS bridge on macOS

A separate desktop VPN client can use this process as a local SOCKS5
service. The desktop client owns its system tunnel. Continuity carries
selected TCP and UDP traffic between the loopback listener and gateway.
The same destination restrictions apply. Applications requiring arbitrary
ports, including plain DNS on port 53, need a different policy.
An HTTPS resolver on port 443 fits the web policy.

Use a web device and a separate local certificate. From the directory
with the configuration, generate the local key once.

```sh
./dist/continuity keygen -id .local/demo/listener
```

Add these fields to the existing client JSON, keeping its gateway
addresses, device identity, server certificate and loopback listener.

```json
{
  "socks": true,
  "udp": true,
  "interface": "en0",
  "local_identity": ".local/demo/listener"
}
```

Replace `en0` with the actual physical uplink. Set `udp` only if the
gateway grants it. The optional `interface` setting binds outgoing TCP
and UDP sockets, including replacement links, on macOS. An invalid
interface or unsupported platform fails closed. When the uplink changes,
stop using this node and restart the client with the correct interface.
An unbound remote connection may loop into a system tunnel.

```sh
./dist/continuity local-link .local/demo/client.json
./dist/continuity connect .local/demo/client.json
```

The first command prints a `localsocks://` URI with a loopback address,
port and SHA-256 pin of the local leaf. It requires a named interface.
The second runs the service in the foreground. Import the URI manually
into a compatible desktop client with pinned TLS support. Keep the process
running while using that node. Refresh the local key and pin before the
seven-day test certificate expires. Never share private keys.

With `local_identity` set, the listener requires TLS 1.3 for SOCKS
negotiation and TCP payloads. UDP payloads still use ordinary loopback
SOCKS datagrams. TLS authenticates the listener to its caller. Other
local processes can also connect. This mode is for a trusted Mac.
The gateway still requires the device's separate mutual TLS identity.
Without `local_identity`, the local SOCKS listener retains its original
plaintext behavior.

## Optional UDP

Set `"udp": true` in both the server's web device entry and the
client's SOCKS configuration. For example, use this device entry

```json
{"certificate":"device.pem","web":true,"udp":true,"limit":12}
```

Add `"socks": true, "udp": true` to the client JSON. Existing configs
keep UDP disabled. A fixed upstream cannot grant UDP. The server only
advertises datagrams if at least one device has permission. All
associations require the same mutual TLS checks as TCP sessions.

Use an application that explicitly supports
[SOCKS5 UDP ASSOCIATE](https://www.rfc-editor.org/rfc/rfc1928.html#section-7).
A TCP-only SOCKS setting will not carry application QUIC. The local
UDP socket accepts the TCP peer's IP and requested source port.
With port zero, the first valid packet selects the port. An untrusted
local program could win that race. Closing TCP releases the association.

* Use public IPv4 or IPv6 literals with UDP port 443. Both ends
  discard invalid addresses, DNS names, SOCKS fragments and payloads
  outside 1–2048 bytes. The port restriction does not validate
  application protocols. Names may be resolved outside the tunnel.
* One association counts as one session against local, device and
  global limits. Up to eight connected destination sockets are kept per
  association. Destinations expire after 30 seconds without a client
  packet. A 60-second client inactivity timer limits the association.
  QUIC timeouts or other errors can end it earlier.
* Each SOCKS association owns a private set of HTTP/3 connections.
  The native packet core shares connections across sessions for the
  same device and uplink. Datagram modes require HTTP/3. Native
  ordered delivery also supports an HTTP/2 transport.
* With `"stats": true`, UDP summaries include `established`, `setupMs`,
  `initialAlternate`, `openRetry`, `alternate`, `durationMs`, `sent`,
  `received`, `localDrops`, `resumable`, `resumes` and `stalls`.
  Setup ends when the attachment succeeds or fails. For successful sessions
  the two address flags describe the first and last attachments.
  `openRetry` records another opening attempt after a transport error.
  `setupFailure` and `retryCause` are empty on an uneventful start.
  Otherwise they classify a failed setup or the reason for an opening
  retry as `canceled`, `timeout`, `denied` or `transport`. The categories
  deliberately omit the underlying error text.
  Summaries omit opening IDs, handles and addresses. Packet counters
  measure local handoff. They cannot prove end-to-end delivery.

UDP summaries also count successfully submitted split packets
(`splitSent`), assembled inbound frames (`reassembled`) and valid halves
left without a match (`unpairedFragments`). These include any repair
frames. Duplicate halves, expiry and shutdown can leave unmatched
fragments. These counters alone cannot determine path loss.

### Gateway UDP timing logs

Add `"udp_stats": true` to the **server** JSON to emit a JSON line on
standard error for each active five-second interval and at shutdown.
By default the gateway neither enables socket timestamps nor starts a
logger. All devices on this process share one set of counters. Lines
include a UTC window end (`timestamp`) and actual elapsed `intervalMs`.
There are no addresses, device IDs, payloads, credentials or raw errors.
Keep the server's standard error private and apply the retention policy
of its service manager. An output error can lose a window.

| Fields | Meaning |
| --- | --- |
| `forwards`, `forwardErrors` | Writes to a connected destination socket, including any failed writes |
| `received`, `agedSamples` | Replies read from destination sockets and the subset with valid receive timestamps |
| `dropTrackedReads`, `socketDrops` | Reads with local drop reporting enabled and usable control data, and newly observed kernel drops on those destination sockets |
| `maxQueueAgeMs`, `queueAgeAtLeast100Ms`, `queueAgeAtLeast1s` | Time from the local kernel software receive timestamp to the return of the socket read |
| `submissions`, `submitErrors` | Original reply submissions to the client transport, including failures |
| `maxSubmitWaitMs`, `submitWaitAtLeast100Ms`, `submitWaitAtLeast1s` | Elapsed time in reply submission, including contention and transport backpressure |
| `handovers` | Accepted resumes of an existing association |

Queue age is available on Linux sockets supporting `SO_TIMESTAMPNS`.
A zero maximum with zero samples means unavailable. The measurement
includes kernel processing and scheduling. A wall-clock adjustment can
skew it, and a cold socket can understate the first delays. Compare
warmed samples. Counter thresholds are cumulative. Values are assigned
to the window in which the corresponding operation **finishes**. A send
still blocked at the cutoff has no elapsed sample yet.

On Linux, the gateway also requests `SO_RXQ_OVFL` on the same sockets.
The first successful packet queued after a drop can carry a new total.
A socket keeps its baseline across reporting windows and handovers.
The gateway reports the increase when it reads the packet. A repeated
total adds nothing. If the socket closes before another packet arrives,
the last losses can go unreported. Zero tracked reads means this metric
was unavailable for the window. A zero drop count cannot rule out loss
elsewhere or after the last observation.

One read can be discarded or submitted later. A successful submission
can also spend more time in transport queues or be lost in transit.
Retransmission traffic does not add new original submissions. The
counters do not measure delivery at the remote application. See
[packet lab](tools/packet-lab/README.md#longer-udp-batches) for an
end-to-end check using synthetic receipts.

### UDP startup

With two addresses the preferred family gets a 100 ms head start on
the QUIC handshake. Transport errors can start the other dial sooner.
Only the first ready path sends CONNECT. A pending losing dial is
canceled once no other flow needs it. An established connection may
already carry other sessions and stays available. The packet core
prefers the last address with a successful attachment. Before the first
attachment it uses the alternate when only that handshake has completed.
The HTTP/3 permission check and the first UDP flow can use the same
authenticated transport. The check consumes no session slot.

For datagrams, the first CONNECT response timeout scales with the measured
round-trip time and variation, bounded between 550 ms and three seconds.
If a pooled QUIC dial times out before CONNECT, the client can retry the
handshake once within the original six seconds. With two addresses it
reverses their order. This also covers a flow joining a nearly expired
dial. A dial retry sets `openRetry` and `retryCause` without consuming
an opening ID or a session slot. A CONNECT transport failure can still
trigger one request retry within the remaining time.
The untried address gets the first chance on a retry. The client can
also redial the failed address on a fresh transport if it is the only
one reachable. Explicit gateway rejections stop setup.

For a new resumable session, the optional `Continuity-UDP-Open` header
contains a random 128-bit lowercase hex value followed by `.0` on
the first request or `.1` on its retry. Either can arrive first.
The gateway scopes the value to the authenticated device and accepts
the retry at most once. If the first request created a session but
the response was lost, the second request replaces the first attachment
in the same slot and returns the same server-issued handle. It cannot
replace a session after application data or a resume. Closed IDs are
remembered for 90 seconds. The opening ID is invalid on resume requests.
Older gateways can ignore the new header and may consume another slot
when the first response is lost. Upgrade the gateway first.

### UDP recovery

The SOCKS adapter requires two addresses for recovery. The SOCKS listener,
TCP control connection and local UDP port stay in place while the client
replaces the outer HTTP/3 connection. The gateway retains live destination
sockets, so their source ports stay the same. No second session slot is
needed. Packets in flight or submitted during the gap may be lost. The
relay does not duplicate or replay them. A destination socket can still
expire or fail independently.

The packet core and dual-address SOCKS clients request a handle on the first CONNECT with
`Continuity-UDP-Session: new`. A supporting gateway returns a random
128-bit hexadecimal handle in the same header. If the header is absent
the client uses the original single-connection behavior. Reattachment
requires the same mutually authenticated device certificate, that handle
and a strictly increasing decimal `Continuity-UDP-Epoch` starting at 1.
The gateway rejects missing sessions and stale epochs. Successful
reattachment retires the previous request. Neither an expired handle
nor a delayed resume can create new destination sockets.

An upstream socket normally has one reader. If an old transport is
still sending a reply at handover, a fresh reader takes the same
socket. The retiring reader cannot read again, close the socket or
remove it after the old send returns. No old packet is replayed on
the new attachment. Up to eight displaced readers and eight retiring
selective handlers may wait for the old transports, per association.
An additional handover that would exceed a limit gets HTTP 429 without
consuming the epoch or interrupting the active attachment. Retiring
workers still count toward the association's lifetime. A long transport
shutdown can delay release of the device slot.

The client samples outer QUIC receive counters every 150 ms. It saves
the byte and packet counts after submitting each application packet.
Both must advance to clear a pending write. This keeps a reply delivered
before the write but counted afterward from hiding a stalled path. Once an interval
goes quiet with an outstanding submission or a blocked datagram writer,
the client sends one byte `01` on the reliable control stream. The gateway
echoes it. The reply timeout scales with measured round-trip time and
variation, bounded between 550 ms and four seconds. Idle applications
generate no periodic probes. A brief interruption may be absorbed by
QUIC. A silent upstream alone does not require a path change.

A failed probe retires that path for new attachments. If a datagram
writer is still blocked after canceling the stream and the connection
has received nothing since the probe, the client closes the stalled
QUIC connection to release its shared send queue. Sibling streams on
that connection must also recover. Ordinary stream closure and failed
probes with incoming connection progress keep siblings connected.

On link failure or probe timeout the client gives the other family
the same head start as at setup when configured. A single-address
packet client redials its only address. For two addresses, the initial
handshake race during recovery gets 100 ms plus the previous transport's
probe timeout. If both stay silent, the client reverses the order for a
fresh race. A dial still in use by other flows is shared. All attempts
must fit the same six-second recovery budget. Only a CONNECT
attempt advances the epoch. A lost response allows one new CONNECT
with a higher epoch, switching addresses when possible.
The client allows six recovery cycles per minute for transport failures.
Following a newly authenticated network change does not consume or
reset that allowance. Each move still has the same time and attempt
limits. A rejection, exhausted retries or failure of both attempts
closes the local association.
Closing SOCKS normally sends `00` to release the session immediately.
After an unexpected disconnect the gateway keeps the session for up to
ten seconds from detection, subject to existing inactivity deadlines.
Restarting either process loses state. A new SOCKS association is then
required.

### Datagram format

Extended CONNECT to `/udp` uses the private `continuity-udp-v1` token
and [HTTP/3 datagrams](https://www.rfc-editor.org/rfc/rfc9297.html#section-2).
The control stream carries no application data. This extension uses a
single association for multiple destinations and is incompatible with
standard CONNECT-UDP. The common case sends one complete SOCKS5 UDP
packet, starting with zero. When it exceeds the current transport
limit, two datagrams each carry a one-byte part number (1 or 2),
a 32-bit big-endian packet ID, then a slice of the original packet.
Part 1 holds the first 1050 bytes. Part 2 holds the remainder.
Each direction has 64 reassembly slots indexed by ID modulo 64.
Only matching IDs within one second can combine. Slot collisions
evict prior halves. Loss of one part loses the packet. There is no
relay retransmission, ordering guarantee or traffic disguise.

### Optional UDP reply repair

The native packet client can request forward error correction on
gateway replies with `"udp_repair": true` and `"udp": true`. The default
is off. On each CONNECT, including resumption, the client requests
`Continuity-UDP-Repair: xor6-1`. A supporting gateway echoes the value.
An absent response selects ordinary datagrams. The client rejects an
unsolicited, conflicting or repeated response. The uplink is unchanged.

With this extension the gateway prefixes each original SOCKS packet
with a type byte (3 through 8 in each group's send order) and a big-endian 32-bit
group number. It sends each immediately. Type 9 carries the same
group number, the XOR of the six big-endian 16-bit lengths, then the
bytewise XOR of the packets zero-extended to the longest length.
The gateway skips parity if the group takes more than 500 ms or the
parity including its header exceeds one third of the original packet
bytes. Original headers add five bytes per reply even without parity.
The ordinary 1050-byte split applies after encoding.

Every attachment starts with one group of six. If the average spacing
within a completed batch is at most 12 ms, the next 18 replies rotate
through three groups. Three adjacent losses can then fall in different
groups. Original packets are never held back. At a steady 5 ms interval
the first packet of a group waits 75 ms for parity instead of 25 ms.
A slower batch selects consecutive groups again. A gap or unfinished
batch beyond 500 ms discards its parity and starts over. Receivers
using the original group format need no change.

Each attachment starts fresh. The receiver retains 16 groups, handles
reordering and suppresses duplicates. Within one second of the first
frame it can reconstruct one absent packet from five originals and
parity. Every reconstructed packet is checked against the destination
policy before delivery. A late original after recovery is ignored.
Two missing originals in one group cannot be recovered together.
This adds bandwidth and can worsen congestion on a saturated link.

With stats enabled, `udpRepair` records whether any attachment negotiated
repair. `parityReceived` counts accepted parity frames. `recovered`
counts reconstructed packets that passed destination policy, including
ones that might later arrive intact. `repairBytesReceived` counts
received repair headers and parity before transport overhead. It
excludes lost frames, duplicates, fragment headers and QUIC overhead.

Run `go test -race -run 'TestUDP|TestInnerQUIC' ./internal/relay`
to exercise local permissions, source binding, packet loss, reordered
fragments, IPv6 setup failure and a real inner QUIC transfer. All
test egress is redirected to loopback. The loss case discards every
37th inner client packet and checks a random 256 KiB echo byte for
byte. Other cases drop all traffic on the original IP family starting
with the 40th inner client packet. They check that both directions
finish on one destination socket. `TestUDPSwitch` verifies the same
source address and port across two family changes and a stream closure.
These are loopback fault tests. They do not measure Internet performance.

### Selective UDP recovery

Enable `"udp": true` and `"udp_retry": true` in the native client for
bidirectional selective repeats. This experimental mode needs HTTP/3
datagrams and a compatible gateway. The default is off. Pick only one
of selective repeats, reply parity and ordered delivery.

The client requires exactly one `Continuity-UDP-Repair: retry-1` in
both directions at the authenticated `HEAD /packet` check and on
each Extended CONNECT to `/udp`, including a resume. It rejects a
missing, duplicate or conflicting reply. Normal UDP permissions,
extended port checks and the session handle still apply. A new
attachment starts fresh sequence numbers and replay state even if
the gateway retains its destination socket. Each direction is independent.

| Type | After the one-byte type | Meaning |
|---|---|---|
| 10 | Sequence, complete SOCKS UDP packet | Original |
| 11 | Original sequence, same packet | One repeat |
| 12 | Highest sequence | End of a burst |
| 13 | Highest sequence, 64-bit missing bitmap | Request up to eight repeats |

Integers use network byte order. Sequences start at 1 and wrap at
2³². Bit 0 is the highest sequence, bit 63 is 63 packets earlier.
Fragmentation wraps a complete frame, using the ordinary split path.
A packet must pass address, length and port validation before it can
advance the receive window. Control frames never reach the destination.

The receiver releases each accepted packet immediately. It allows
24 ms for reordering before asking for missing packets, oldest first.
It asks once per hole. A sender with live entries emits a single
type 12 after 60 ms of silence so a missing final packet can be noticed.
The interval starts when all pending original submissions have finished,
including both halves of any split packet. The marker names the newest
successfully submitted sequence even when the transport completes writes
out of order. Reverse-direction gap detection runs while sends wait.
Only requested gaps remain eligible beyond the 64-packet bitmap, up
to 1,024 sequence positions. The first original or valid repeat wins.
A delayed second copy is discarded. No sequence or request crosses
an attachment boundary.

A sender keeps up to 1,024 original packets per attachment and
refuses a repeat once the local packet age reaches 1.5 seconds.
Packet storage is capped separately at 1 MiB. Up to 64 pages of
16 KiB are allocated on demand. Each packet fits wholly within one
page. The oldest page can be recycled before the sequence limit,
so the effective history depends on packet size. Slots store the
page generation to prevent old requests accessing recycled data.
Payload bytes are cleared on use, replacement, expiry cleanup and
close. Active senders can reuse up to 16 scrubbed spare pages within
the same byte ceiling. Idle cleanup releases storage. A sender can send one full
repeat initially and earns one additional byte per three original
bytes, including the five-byte packet headers. Unused credit is
capped at six maximum-size repeats. Splitting and transport overhead
are outside this budget. Each side has a feedback timer and a separate worker draining up to
four queued replay requests. A delayed replay no longer stops the timer
from requesting missing data in the reverse direction. Excess requests
can be dropped. Both workers still share the transport's send queue.

Loss of feedback, a burst beyond the window, queue pressure, a
slow round trip or a lost repeat can still leave a gap. Repeats
arrive later and can duplicate work done by an inner transport.
Applications with short deadlines should measure tail latency.
See the [packet lab](tools/packet-lab/README.md) for separate
measurements of original delivery, late arrivals and recovery.

### Ordered UDP delivery

A native packet client can opt in with `"udp_stream": true` and
`"udp": true`. It excludes selective repeats and reply repair.
The client checks the pinned server using authenticated `HEAD /packet`
with `Continuity-UDP: 1` and a carrier-specific delivery identifier.
The standalone client gives HTTP/3 a 150 ms head start. The managed Mac
client checks both transports in parallel. Permission checks allocate no
session. The first matching grant supplies the initial transport and address.

| Outer link | Delivery header value | Attachment |
|---|---|---|
| HTTP/3 over QUIC | `stream-1` | Extended CONNECT to `/udp` |
| HTTP/2 over TCP | `stream-h2-1` | Duplex POST to `/udp` with unknown body length |

The header name is `Continuity-UDP-Delivery`. Both the selected check
and every attachment require an exact echo. Missing, repeated or
conflicting confirmations fail. A native ordered opening also requires
the server's session handle. A transport error allows one serial retry.
On a single address this uses the other carrier. For a new association with
two addresses, the client can spend up to a second checking the pinned
routes again and retry on the first one that answers. The check and both
attempts share six seconds. An explicit attachment rejection ends setup.
The client never falls back to datagrams.

Both carriers use the same device quota, opening IDs, epoch rules,
destination policy and upstream sockets. This allows recovery on one
address even when one outer transport stops working. Each direction
uses one sequence of records. Record types are single bytes.

| Type | Body | Purpose |
|---|---|---|
| 0 | Empty | Client releases the session |
| 1 | Empty | Resumable client probe or matching gateway response |
| 2 | Big-endian uint16 length, then the entire numeric SOCKS UDP packet | Application data |

Data records contain 11 to 2,070 bytes after the length. The address
family fixes the header size and payloads must be 1 to 2,048 bytes.
The original destination policy and source checks still apply.
There are no fragment or parity records. A malformed record ends
the affected association. Writers serialize records and abandon
the attachment after a partial write. A resumed attachment can
reuse upstream sockets but never replays an interrupted packet.

While HTTP/2 is active the client samples application activity once
per second. It sends a probe after a quiet sample if any submitted
packets remain unprobed. Receiving a reply and then losing a write
in the same sample still triggers this check. The probe reply deadline
is three seconds. Idle connections generate no periodic probes.

Halfway through the deadline, an application that kept sending without
a reply can use an existing HTTP/3 connection to the other address.
The client asks for an authenticated grant on that connection. Only a
matching grant while the original path is still silent can start an early
handoff. A cold or unavailable alternate keeps the ordinary deadline.
The check opens no new connection and sends no application data.

A stalled HTTP/2 pool is replaced for new packet attachments only.
Authenticated checks on fresh HTTP/2 and HTTP/3 can run together for
up to two seconds within the recovery budget. Existing TCP sessions
continue independently.

Both transports recover missing stream bytes while the attachment
survives. Loss can delay later records and probes. HTTP/3 streams
share congestion control. HTTP/2 also shares TCP ordering across
flows on the same connection. Loss on the destination leg, session
expiry and local overload can still lose UDP packets. `udpStream`
records actual negotiation. `udpStreamH2` means at least one attachment
used HTTP/2, including sessions that changed carrier. A false value
on a plain datagram session says nothing about availability of HTTP/2.

The [packet lab](tools/packet-lab/README.md) measures late and missing
replies. The following loopback tests exercise a carrier change and a
silent TCP outage without changing network settings.

```sh
go test -race -run '^Test(NativeUDPCarrier|RecordCarrierRotation)$' ./internal/relay ./internal/link
CONTINUITY_UDP_BLACKHOLE=1 go test -race -v -run '^TestUDPH2Blackhole$' ./internal/relay
```

## TCP operational behavior

The client shares its HTTP pools across streams using the same identity.
The first successful HEAD binds the session to the verified certificate
and opens the destination. Racing requests reuse one pending dial.
Web destinations are sent inside TLS in the opening request only. A
successful response must acknowledge the upstream connection before
the client reports SOCKS success. The service keeps closed session IDs
in memory for 90 seconds to reject late reopens.

### Connection capacity

New pairings use `"auto_limit": true`. The gateway shares a single budget
across devices, TCP, UDP and proxied DNS. It checks available memory and
the open-file limit at startup and every ten seconds. When capacity drops,
existing sessions continue. The gateway can accept new sessions again as
resources recover. Direct and blocked traffic in Celare uses no gateway slots.

The estimate reserves 64 descriptors for other work. Each Exchange flow
uses a planning allowance of 8 MiB and eight descriptors. A [Session](SESSION.md)
connection reserves five of those allowances for its shared queue, history and
transport, including while it awaits recovery. Each destination on that
connection adds 2 MiB and two descriptors to the estimate. Actual use varies
with buffering and retries. Linux also checks visible cgroup v2 limits and
the Go memory limit. The gateway accepts up to 1,024 active sessions in total.
HTTP/3 reserves room for uploads and cleanup alongside long-running downloads.

For a fixed device quota, replace `auto_limit` with `"limit": 64` or another
value from 1 to 1,024. The shared budget still applies. Omitting both options
keeps the manual default of 12. Older configurations keep their explicit limits.

A compatible client [releases interrupted exchanges](EXCHANGE.md#interrupted-exchanges)
when possible. Unattended TCP sessions expire after 90 seconds without requests,
checked every ten seconds.
Local connections have a four-minute inactivity deadline. The gateway
uses a 12-second request deadline for discrete requests and a progress
deadline for continuous downloads. If another path has authenticated,
reads and small writes that stop progressing for four seconds can retry
early. A partially received streaming frame has the same four-second
budget from its first byte when a compatible reserve has authenticated.
This bounds the wait for a frame arriving in small pieces. Subsequent
attempts get the regular silence deadline. See [frame recovery](EXCHANGE.md#detecting-incomplete-frames).

A compatible client and server automatically negotiate continuous
downloads with byte-level resume. Use `"blocks_only": true` in the client
JSON to force legacy downloads during a comparison. See
[the download specification](EXCHANGE.md#continuous-downloads).

### Slow transfers

With the default zero threshold, pooled streaming clients compare
recent network reads on the two transports at each gateway address.
The first frame of at least 4 KiB primes the measurement. Subsequent
frames of at least 4 KiB contribute to windows of at least 96 KiB.
Heartbeats and smaller frames taking at least 500 ms reset the windows.
Each replacement stream starts new windows. Measurements exclude
local writes, credit queue waits and payload already buffered by a
comparison. The last buffered frame can prime a fresh sample.

After a successful session including DELETE, the pool can retain one
rate per path for 30 seconds. The rate covers all complete windows of
the measured stream. If its last two windows each took at least 500 ms,
the next opening can give the other transport up to 120 ms of priority.
A measured alternative needs at least 1.5 times the rate. An authenticated
alternative with no recent sample can get one trial per slow sample.
The managed Mac core requires evidence before it gives HTTP/3 priority
over slow HTTP/2. The same preference applies to the combined initial
request on a warm path. Both paths stay available.

The managed Mac core can test a verified transport at the same IP
while the original stream keeps delivering bytes. It can try at most
one payload GET per download for this comparison. Each attempt starts
with an empty receipt for data already written. Attempts across the
pool must start at least four seconds apart. A slow
receipt or more than 96 KiB of new delivery cancels the test. At exactly
96 KiB, only the sustained HTTP/3 test can continue, and only if the
receipt took at least half the previous window. This lets one delayed
burst through while avoiding duplicate traffic on a recovering link.

If the short 390 ms receipt expires without a response, a later slowdown
on the same stream can trigger one more empty receipt. At least 192 KiB
must have arrived since the first attempt, and the new measured time
per 96 KiB must be at least one second. The new receipt carries the
current cursor. Rejection and cancellation cannot trigger this retry.

Two situations can trigger the test.

* **Slow from the start or after a slowdown.** The first 64 KiB or more
  after startup takes at least 1.2 seconds per 96 KiB, or two complete
  windows each take at least one second per 96 KiB. The second transport
  usually needs 96 KiB of complete frames and twice the live progress.
  A verified end marker can shorten a sample to 32 KiB. HTTP/2 can take
  up to two seconds and 224 KiB to prove a lead of at least 1.5 times
  the original progress once it has delivered at least 144 KiB.
  If the measured time is under 1.5 seconds and at least two pages
  would overlap, a gateway that advertised support can send the
  offset preview described below. The receipt still has to return
  within half a window or 720 milliseconds, whichever is shorter.
* **Sustained slow HTTP/3.** After at least four windows, both latest
  windows take at least 450 milliseconds per 96 KiB, with the faster of
  the two under a second. A compatible HTTP/2
  gateway can supply a [preview further ahead](EXCHANGE.md#previewing-buffered-data)
  if the receipt comes back within 390 milliseconds. The original stream
  must deliver the intervening bytes. The preview must beat the recent
  rate by at least 25% after its first 64 KiB and hold a live lead.

Both checks reuse the same destination connection. Slow or canceled
previews can still cost bandwidth, especially on a shared route.
Older gateways keep the first check.

If the second check wins on a short burst and slows down again, the
client can return once after two fresh windows. When a download over
1 MiB finishes, the core can close idle connections to the sampled IP
if that preview lost or its winning rate was below 3 Mbps. This avoids
reusing a stalled idle connection. The next request may need a fresh
handshake. Other active streams stay open.

New connections need not wait for the whole download to finish. Once
the winning stream delivers two fresh windows, a window delivered
within one observed request round trip can guide new openings on
that IP for the remaining fraction of the round trip (at most 450 ms).
A new window can refresh this hint. A heartbeat, stream exit or loss
of access to the transport clears it. The hint cannot bypass a recent
failure or change the saved rate before the session completes.

If HTTP/3 won a comparison of at least 96 KiB against HTTP/2, the old
TCP connection may still have a backlog. For the next eight seconds a
new HTTP/3 opening can use a separate HTTP/2 connection for its usual
standby HEAD. It waits up to 600 ms for the HTTP/3 response first.
A timely success keeps the original standby. A delay or transport error
can trigger one extra TLS connection per address in that interval.
Requests to the same address can share it after a successful HEAD.

The extra connection uses the original interface, gateway certificate
and client identity. Its standby HEAD has a three-second budget. A
transport failure can retry that empty HEAD on the original connection
with the same session ID. A rejection or caller cancellation ends the
attempt. No extra upload or new connection to the destination is needed.
If the standby fails while resuming a download, the client can return
to the original connection after the usual alternatives fail. A data
upload that lost its receipt may repeat the same part once after a
verified HTTP/2 retry delivers fresh bytes on its original path.
The gateway checks the part number and digest before acknowledging it.
The extra handshake can cost time and bandwidth if both paths are slow.

Two consecutive windows of at least two seconds each also allow
[earlier recovery of an incomplete frame](EXCHANGE.md#overlapping-a-cursor-read).
A slow origin or shared bottleneck can affect both transports. Sampling
uses existing transfers, stores no destinations and leaves UDP unchanged.

#### Manual threshold

The optional client setting `"slow_download_kbps": 1350` enables one
transport change during a continuous download. The value is a decimal
kbit/s threshold. A positive value replaces automatic rate comparison
and earlier bulk recovery. Tune it from
completed downloads on your link. A slow origin or a shared bottleneck
can also reduce throughput, and switching may add latency.

After the first frame of at least 4 KiB, the client measures network
reads in successive windows of at least 96 KiB. Two consecutive windows
must each take at least half a second and fall below the threshold.
Heartbeats and frame reads of two seconds or longer reset the sample.
Local writes and credit queue waits are excluded. A recovered stream
starts fresh measurement windows after its first data frame. Only a verified peer
on the other transport at the same IP that negotiated continuous delivery
is eligible. The replacement request starts after the last fully written
frame. The original path remains available for failure recovery.

For the next minute, new connections using the same pool give the other
transport a head start of up to 120 ms, unless both are marked slow.
This manual policy keeps expiration times in memory.

### Diagnostics

With `"stats": true`, the client writes one JSON summary per attempted
Exchange session to standard error. It records elapsed time including
shutdown, final transport, negotiated download mode, request count,
retries, detected stalls, attempted speed-based moves (`slowSwitches`)
and success. Session shutdown may fail after the application has received
its entire response. Verify the byte count at the application as well. The last family and negotiated
paths are recorded without the actual IPs.

For streaming sessions, use these fields to distinguish where time went.

| Field | Meaning |
|---|---|
| `frameTimeouts` | Early stalls with part of a frame buffered. Included in `stalls`. |
| `replayTimeouts` | Incomplete frames reaching the full timeout on a retry before any new payload was delivered. Separate from early stalls. |
| `bulkHeadStarts` | Opening HEAD requests delayed by recent bulk transfer measurements. |
| `bulkHedges` | Subset of `frameHedges` used to compare delivery rates or recover an incomplete frame early after two very slow windows. |
| `speedChecks`, `speedWins` | Comparison attempts, including a possible second receipt, and the subset that moved the download to the faster transport. A win describes that sample only. The download can still fail later. |
| `frameHedges` | Extra cursor GETs for partial frames, missed heartbeats or slow delivery. A failed rate comparison leaves partial-frame recovery available. |
| `hedgeWins` | Verified replacement reads selected by the watchdog. These count separately from retries and stalls. |
| `sameTransportWins` | Subset of `hedgeWins` that opened a fresh request on the current transport after comparing recent successful reads. |
| `hedgeWaitMs` | For the latest win, time to launch from the first fragment or last delivery after a missed heartbeat. Zero for a speed comparison. |
| `maxH3ResumeMs`, `maxH2ResumeMs` | Longest successful recovery GET per transport across both addresses, from dispatch through the first complete frame or a winning comparison sample. Includes winning overlaps and ordinary retries. Excludes initial opens, renewals, failed reads and time writing locally. |
| `hedgeReadMs` | For the most recent win, time from launch through staging the verified frame or comparison sample. Includes scheduling, response headers and payload. |
| `maxFrameReadMs` | Longest wait for a frame, including header, body and any wait for the sender. Includes interrupted reads and heartbeats. |
| `maxLocalWriteMs` | Longest time writing a complete data frame to the local endpoint. |
| `maxCreditQueueMs` | Longest wait for room in the local queue of credit updates. This excludes the remote response. |
| `heartbeats` | Complete idle frames received during this session. |

Both hedge durations are zero without a win. These durations can overlap
the main reader's wait. Do not sum them with `maxFrameReadMs`. See the
[overlapping read policy](EXCHANGE.md#overlapping-a-cursor-read).

A large frame read time alone cannot distinguish a slow origin from
network delay. Durations are in whole milliseconds. The summary
omits names, destinations, session IDs, payloads and keys. Outside
these summaries the OS and server TLS stack can still report errors
that include addresses. Keep diagnostic files private.

The operator can observe destinations, timing and traffic volume. The
network can see peer addresses, ports and traffic patterns. A single
server IP is a common point of failure. No independent review has
established security or resistance to traffic classification.

### Optional combined opening

Set `"queue_start": true` on a fixed-service client or pinned local
SOCKS client to enable [combined opening](EXCHANGE.md#combined-opening).
Leave it off for applications needing an immediate remote refusal code.
It requires cursor downloads. Generate a new local link with `local-link`
after changing the setting. A queued link adds `&queue=1`.

For a pinned local listener both ends must negotiate `socks-queue/1`
over loopback TLS. On TCP port 443 this allows the companion to acknowledge
local acceptance before the destination is confirmed. Later failures close
the stream. Other SOCKS clients retain the ordinary connection reply.
After a previous gateway capability advertisement, the client waits up to
40 ms for initial data, then falls back to the normal opening if empty.
The stats field `prefixStart` indicates a confirmed combined response.
Run `python3 tools/latency.py dist/continuity --queue --rtt 180` for the
isolated fixed-service test. This option can increase latency on a
degraded path, since the first payload is sent over just one transport.
