# Session

Session carries proxied TCP, UDP and DNS over one encrypted connection to
your gateway. Try it if you want to limit connection setup traffic or if
your network has unreliable UDP. Exchange remains the default. It can be
faster to start and can move a running download between networks.

## Use it in Celare

Update both ends to Continuity 0.2.9+ and Celare to 0.4.8+. Follow
[the upgrade guide](INSTALL.md#update-the-mac-core) for the Mac core and
the paired gateway. A gateway upgrade interrupts active Continuity connections.

Right-click your saved Continuity profile and choose **Transport → Session · One connection**.
Celare verifies the pairing and gateway support before saving. Connect again
to use it. Choose **Exchange · Automatic** to restore the previous transport.
This choice leaves your routing rules, DNS configuration and active VPN alone.

From Terminal, check first and then save.

```sh
celare nodes transport "My VPS" session --check
celare nodes transport "My VPS" session
```

For a new VPS, run `continuity setup root@YOUR_VPS --session` once.
The installer still provisions both TCP and UDP so that Exchange remains
available. For an existing pairing, the gateway upgrade uses your original
options. Switching transport needs no new credentials.

## Privacy and performance

Each connection uses mutually authenticated TLS 1.3 over HTTP/2. Both
ends require a verified certificate chain and an enrolled leaf pin. The
client checks the gateway IP. Session also requires a hybrid key exchange
supported by Go's TLS library. The connection fails if either peer cannot
meet these requirements. There is no automatic fallback to another mode.

Small writes can share a record. Each side varies record sizes with random
padding before encryption, using up to 2 KiB of initial allowance plus one
byte per eight unpadded record bytes. Up to 8 KiB of unused allowance
carries forward. Reconnecting does not refill it. At high transfer rates
many records are full. Padding cannot hide the gateway address, traffic
volume, burst timing or handshake characteristics. [See privacy limits](PRIVACY.md).

No periodic application traffic is needed for an idle tunnel. An unanswered
write or a pause after at least 128 KiB of incoming data in a burst can
trigger one encrypted check. Its reply never triggers another check. The
OS can still send TCP control packets. A lost segment can delay all flows, including
UDP. A change of network interface can require a full reconnect. Use Exchange
when live handoff matters.

## Recovery and limits

After a short interruption, a replacement connection authenticates again
and both peers report the last complete record they received. The gateway
requires the same device, session handle and permissions. Only one reader
and writer can own a session at once. A confirmed destination stays open.

Each peer retains up to 4 MiB or 8,192 records of **unencrypted application
data in memory** for replay, whichever limit comes first. Each record
expires within 15 seconds, even while more data arrives. On reconnect,
each peer clears the records the other has acknowledged. A disconnected
gateway session lives for up to 15 seconds. A missing prefix, changed
permissions, expired state or a gateway restart can end the affected flows.
The client never tries to reconstruct a lost connection by opening the
destination again.

The gateway still enforces the [device and resource limits](GATEWAY.md#connection-capacity).
One blocked flow can use up to 2 MiB of receive credit. All flows on one
session share 32 MiB of receive queue capacity. Small frames also pay a
minimum queue charge. Excess data closes the affected flow.

## Wire format for version 1

* One full-duplex HTTP/2 `POST /session` with media type
  `application/octet-stream`. The authenticated response confirms the
  protocol version, enabled transports and destination grant before use.
* The first response supplies a random 24-byte handle and generation 1.
  A replacement sends that handle, a higher generation and its receipt.
  Record counts are implicit and independent in each direction. A receiver
  advances its receipt only after dispatching an entire record.
* Each record begins with two big-endian 16-bit lengths. Total length covers
  header, frames and padding, up to 16,375 bytes. Used length excludes
  padding. Each frame has an 8-bit kind, 32-bit flow ID and 16-bit payload
  length followed by that many bytes.
* Kinds 1 and 2 open TCP and UDP flows to a binary IPv4 or IPv6 address
  followed by a 16-bit port. Kind 3 carries data, with one datagram per
  UDP frame. Kinds 4 and 5 signal a TCP half-close or a flow reset.
  Kind 6 returns credit as a 32-bit count. Kinds 7 and 8 check progress
  on flow zero. Other flow IDs increase monotonically and never repeat.

Run the loopback measurements without a VPS.

```sh
go test -race ./internal/session ./internal/relay -run 'Session|History|Progress|Padding|SharedRanges'
CONTINUITY_WIRE_TEST=1 go test -count=3 -v ./internal/relay -run '^Test(PacketWireCost|SessionWireLengths)$'
```

The optional macOS measurements count bytes at TLS and QUIC sockets. They
exclude IP and link headers. The two modes run sequentially and use fresh
local certificates and synthetic echo traffic.
