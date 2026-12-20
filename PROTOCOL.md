# Flow/2

In steady state, one mutually authenticated TLS connection carries bidirectional HTTP/2 streams over TCP. Each stream represents a TCP connection or UDP association to one numeric destination. Streams on a connection share congestion control and the underlying network path. An admitted UDP association can also carry packets outside the stream when both ends support the optional datagram path.

## Establishing a connection

On first use of a single-address profile, if TCP is still connecting after 500 ms, the client allows one more TCP attempt on the same interface to the same gateway. Only the first successful socket proceeds to TLS. The client cancels the other attempt and closes any late socket. An immediate failure ends the attempt. Dual-stack profiles try addresses sequentially. Reconnects after admission, stall recovery and uplink changes keep a single dial per address.

Peers require TLS 1.3, ALPN `h2`, a supported hybrid ML-KEM group, and pinned leaf certificates in both directions. The client verifies the gateway IP against the server certificate. Session tickets and early data are disabled. The client uses the standard Go HTTPS ALPN offer. If the peer selects HTTP/1.1, verification stops before the first HTTP request. No downgrade or plaintext retry is allowed.

The client sends `HEAD /flow` with `Continuity-Flow: 2`. Optional `Continuity-UDP: 1` and `Continuity-Ports: 1` request UDP and extended port grants. A successful response has status 204 and echoes the selected headers. Additional ports appear in `Continuity-TCP-Ports` and `Continuity-UDP-Ports`. It rejects changes to the granted port sets for the lifetime of the core.

A health check repeats the authenticated HEAD on the existing connection. It opens no destination.

## Opening a destination

The client opens a streaming `POST /flow` with the same capability headers. A single Go `http.ClientConn` owns the session. No proxy environment variables or redirects are used. The first reliable record has a 20-byte payload.

| Offset | Size | Value |
| --- | --- | --- |
| 0 | 1 | OPEN format 1 |
| 1 | 1 | Bit 0 selects UDP, bit 1 selects IPv6, remaining bits zero |
| 2 | 2 | Destination port in network byte order |
| 4 | 16 | IPv6 address or IPv4 followed by 12 zero bytes |

The gateway checks each request against the device certificate, destination policy, and available capacity before dialing. It sends status 200 with `Continuity-Flow: 2` after opening the destination. While awaiting the response, the client may send up to 4,096 bytes of records after OPEN, including headers and padding. The client can send OPEN and the first available record in a single HTTP/2 write. It never waits for application bytes to send OPEN, so a destination can send a greeting first. TCP reads may span multiple records. A UDP packet that does not fit waits intact for admission. It never retries a submitted OPEN or replays application bytes.

## Moving data

Every record starts with two unsigned 16-bit network-order integers. The first counts the entire record, including this four-byte header. The second counts payload bytes. The remaining bytes are padding. Payloads must be nonempty. A record can occupy at most 16,375 bytes, or 256 bytes for OPEN. Each direction shares a padding allowance of 2,048 initial bytes plus one byte earned per eight unpadded record bytes, capped at 8,192 available bytes.

- TCP bytes arrive in order. A clean request EOF ends the upload. The server sends a four-byte FIN record (total length 4, payload length 0) before a clean download half-close. This lets the client finish its upload. An incomplete record fails the stream.
- Each UDP packet sent on the stream occupies one record, up to 2,048 payload bytes. Transport retransmissions preserve order and can delay newer packets. All HTTP/2 streams share TCP loss recovery, including flows to unrelated destinations.
- Each direction uses a 2 MiB per-stream receive window within an 8 MiB connection window. Even 1,024 pending streams use at most 4.25 MiB including OPEN records. This leaves connection credit for other traffic during a burst of new destinations.
- The Linux gateway requests BBR on its listener and sets `TCP_NOTSENT_LOWAT` to 1 on each accepted socket. This asks Linux to signal write readiness when the unsent queue drains, giving HTTP/2 a chance to schedule smaller replies during bulk transfers. A write can still queue a full record. The threshold does not cap data in flight or remove TCP loss recovery delays. Unsupported options leave the host defaults in place. No system-wide settings change.
- After the first 32 KiB of each TCP stream, a sender can yield for up to 250 ms per record before handing more data to HTTP/2. Each direction shares one queue check across streams. Short requests and UDP datagrams bypass this wait. Linux checks for more than 8 KiB of unsent data on uploads and downloads. The macOS client checks upload readiness with a 64 KiB `TCP_NOTSENT_LOWAT` threshold. If the socket or descriptor does not support the check, normal HTTP/2 backpressure applies. These local choices do not change the wire format.
- A new OPEN can also make bulk uploads yield if the client observed continuous socket backpressure for at least one initial gateway round trip (minimum 32 ms) within the last 750 ms. If that round trip is 250 ms or longer, only the usual socket check applies. The grace period is 1.5 times the authenticated gateway round trip, with a 40 ms minimum. After that, overlapping OPENs share at most 750 ms of priority. Priority ends sooner if they all finish. This requires no extra messages and leaves the 250 ms per-record wait budget in place.

## Optional UDP path

The gateway setting `datagrams` binds UDP on the TCP listener address and port. For UDP associations the client requests `Continuity-Datagram: 1` in the POST. Only after normal device, port, capacity and destination checks can the gateway return a random 16-byte context in that header as unpadded base64url. Missing negotiation leaves the association on HTTP/2. Closing the stream removes the registration. A UDP packet cannot open a destination.

Both peers export 64 bytes from that TLS connection using `EXPORTER-Continuity-Flow2-Datagram-v1` and the full context. The first 32 bytes key AES-256-GCM toward the gateway, the rest toward the client. Each packet starts with the first eight context bytes and a big-endian 64-bit word. The header is authenticated as associated data. Four zero bytes followed by the word form the nonce. A 16-byte tag follows the ciphertext. The high two bits select whole packet (0), first part (1), last part (2) or probe (3). Each direction increments one counter across all kinds from 1 through at most 2³²−1, then uses the stream. Receivers accept authenticated counters once within a 64-packet window.

Each UDP payload on the network is at most 1,232 bytes. Application packets of 1,201 to 2,048 bytes use two consecutive counters, with 1,200 bytes in the first part. The receiver keeps at most 16 partial packets per association. Either part can arrive first. Missing parts or a slot collision can drop a packet without blocking later traffic. Flow adds no retransmission or congestion controller to this path. Applications such as QUIC handle loss.

The client probes with 1,200 encrypted zero bytes. The gateway requires the TLS peer IP and pins the UDP source port on the first authenticated probe. It answers with an equal-size probe and waits for authenticated data before sending application replies over UDP. The client confirms the path on an authenticated reply. A socket write error or four seconds without confirmation moves new sends to the stream. The client retries the probe on demand, at most once every four seconds. Packets already sent are never replayed over TLS. A changed NAT port requires a new association for UDP delivery. Packet lengths, timing, association identifiers and counters are visible.

## Ordered TCP downloads (experimental)

With a UDP-enabled device and client, the initial authenticated HEAD can offer `Continuity-Downloads: 1`. A gateway with `downloads` enabled binds UDP on its TCP port and returns one random 16-byte context for this TLS session in the same header. It uses the same packet protection and IP check as a UDP association. The two gateway settings are independent. A missing grant keeps the original TLS stream format. Health checks leave the grant unchanged.

The client can offer `Continuity-Download-Mode: stripe8-2048` on that HEAD. The gateway echoes this exact value in the grant to enable the larger window and striped parity for the session. Without agreement, both peers use the 512-record window and consecutive recovery blocks.

The client opens one connected UDP socket on the same interface as TLS. A full-size probe receives a 1,200-byte encrypted reply with a zero stream identifier followed by a random 16-byte challenge. The client must echo the first 24 bytes on that UDP path within four seconds before the gateway can send download data. The gateway confirms the echo with an eight-byte zero identifier. Until confirmation or authenticated download data arrives, the client can repeat the probe after 500 ms and again after another second. A repeat does not invalidate an outstanding challenge. After idle, a new request can trigger another probe. The server accepts the validated path for new downloads for 15 seconds after proof or feedback. There is no idle keepalive.

For each TCP POST the client reserves a unique positive 64-bit identifier on this session and sends it in decimal in `Continuity-Stream`. The gateway echoes it after the ordinary authorization checks and destination dial. The client waits for this matching response before delivering buffered data. Neither proof nor a UDP message can open a destination. The first eight bytes of every encrypted UDP payload identify its stream in network byte order. A bounded queue per stream keeps blocked application writes off the shared receive loop. Closing the TLS session retires its UDP socket and routing entry.

Each response record begins with an eight-byte big-endian sequence number starting at one. A UDP record carries up to 1,182 bytes after the number. A TLS record carries up to 16,363. The client writes each number to the app once in order and bounds gaps by both record count and payload size. Each download allows 512 records and 605,184 payload bytes by default, or 2,048 records and 2,420,736 payload bytes in striped mode. The gateway starts with 16 slots per active download and grows the buffer as it fills. At most four downloads per session can retain more than 512 records at once. Others continue within their original limit. The gateway releases that extra capacity when the retained records drain, on fallback or when the stream ends. An empty numbered record over TLS marks the next expected number at the end, followed by the normal FIN. An early FIN or unresolved gap fails the stream.

A UDP acknowledgement carries three big-endian 64-bit words after the stream identifier. They report the highest contiguous record written to the app, the UDP record just received, and a receipt bitmap. Bit zero denotes that record, bit one denotes the preceding record and so on. A zero record number and bitmap report progress when a late TLS record releases buffered UDP records. Each receipt frees one place in the shared congestion window at most once. Only contiguous delivery releases retained payloads.

The receiver batches up to eight UDP receipts per stream. The first pending receipt starts a six-millisecond timer. The first four records, reordered records and records that close a gap receive immediate feedback. Before reporting an older record, the receiver flushes any newer pending bitmap. A slow application can delay feedback only on its own stream.

All downloads share an initial allowance of ten outstanding UDP records. Until the first round-trip sample, striped mode reserves four of those places for copies of the opening records. In striped mode three consecutive, immediately acknowledged records of at least 1,024 data bytes each provide a startup estimate. The gateway ignores this estimate on paths shorter than 80 ms, during repairs and when the records predate a rate reduction. It normally caps the initial increase at 64 records. Two consistent receipt intervals within 25% of each other can raise the ceiling to 192 if the sender produced a burst and the inferred packet spacing is at least 50 microseconds. When the interval estimates agree within a factor of two, their sum divided by four estimates the spacing between the original packets and their copies. On a later stream a substantially faster sample can raise the pacing rate by up to a factor of two per round trip.

When at least a quarter of a fresh receipt sample is missing and the round trip has grown by over 10 ms, the gateway can lower its sending rate immediately. It requires at least six separate gaps. Once 64 records are available, at least a quarter of that receipt history must also be missing. One continuous burst of loss cannot trigger this response. It measures samples over at least 16 record numbers and 12 ms, ignoring samples aged 150 ms or more and jumps beyond the receipt bitmap. Records already in flight on the affected download release credit without repeating that reduction. The sender serves the earliest eligible gap before new data, on the shared pacing clock. A late receipt cancels a queued repair.

After a window of acknowledgements the gateway adjusts it using repair frequency and the lowest measured round trip in that window. A healthy round adds the smaller of the current allowance and 96 records, up to 512 outstanding records. In striped mode the growth and outstanding limits are 384 and 2,048 records respectively. A clean round with a pacing estimate can release one additional slot per receipt within those limits. Sustained delay or loss reduces the window. Warm windows use the shortest observed round trip to pace groups of up to eight new records. The gateway forgets the estimate after 15 seconds idle. A stream with no outstanding UDP records can use TLS immediately when other streams occupy the entire window.

The first four UDP records numbered 1 through 4 are sent twice to cover a short response that cannot trigger gap detection. Each copy uses a new packet counter. In striped mode a short opening can receive one early retry if all initial records are unacknowledged, no other download has data in flight and the pacing clock is free. This applies only to records 1 through 4 on a path with a measured round trip below 400 ms. The gateway waits at least 200 ms and at least 1.5 times the minimum round trip after the last opening record. It skips the retry if there is insufficient time for feedback before the original one-second deadline. Retried records do not supply timing samples. If the retry confirms only part of the opening, the gateway fills the remaining gaps over TLS at the deadline and keeps UDP available for subsequent data.

Three confirmed later records trigger selective repair. A timer can queue up to four overdue records when no later traffic is available, or up to 64 from the original flight during a rate reduction. A record can trigger up to three repair attempts. The timeout starts at one second, then follows measured round-trip time and variation within 200 ms to three seconds. A received record waiting for a TLS prefix has at least two seconds to drain.

A failed UDP write, exhausted repairs, or a timeout with no round-trip estimate sends only the unconfirmed records over TLS in order and keeps that download on TLS. The client discards duplicates before writing to the app. A failed TLS connection still terminates the stream.

### Loss recovery blocks

A repair outside the flight already covered by a rate reduction enables parity. A rate reduction or 128 consecutive clean receipts across rounds switches it off. The default layout protects blocks of 32 consecutive UDP data records, starting at numbers 1, 33, 65 and so on. The data goes out immediately. Eight extra packets per protected block let the receiver recover up to eight missing records if enough independent parity packets arrive. Parity needs no acknowledgement of its own. A short final block of `n` records uses `ceil(n/4)` parity packets at EOF, except for a response covered by the initial four duplicated records. A block with TLS gaps need not be protected.

Striped mode keeps the first 64 records in the default layout. Starting at record 65, each stripe covers 256 records. For offset `i` within a stripe, the lane is `i % 8` and the column is `floor(i / 8)`. Each lane is a separate recovery block. The sender transmits data in original order and emits parity by row, then lane. In striped mode each row charges the shared pacing clock for its actual packet count. The sender skips remaining rows if the pacing backlog exceeds 8 ms. The final record number encoded in a parity packet belongs to that lane. At EOF each lane independently uses the short-block rule. A single burst of 64 losses inside a fully protected stripe costs each lane eight symbols, recoverable if the other symbols arrive. Additional losses can require retransmission.

Parity packets use the same authenticated datagram format and fresh counters as data packets. The top bit of the record number marks parity. The lower three bits give the row index and the intervening 60 bits encode the final data record number of the block minus one. A source symbol consists of a two-byte big-endian length and up to 1,182 data bytes, zero-padded to 1,184 bytes in total. The remaining columns of a short block are zero. Cauchy matrix entry `(r,c)` is the multiplicative inverse of `(32+r) XOR c` in GF(256) with polynomial `0x11d`. Row and column indexes start at zero. Each parity packet carries one row applied to all source symbols.

The receiver retains at most 16 recent blocks per download and delivers reconstructed records through the same ordering and duplicate checks. A missing block or insufficient parity still allows normal selective repair. Parity increases bandwidth use and does not replace encryption or authentication.

## Observable metadata

The two endpoints can independently add an optional `Padding` field to encrypted capability checks and successful stream setup headers. Its value carries no identity or control information. Receivers ignore it and never copy it into a reply. Each field spends 12–192 bytes plus a 16-byte reservation from the same directional allowance as data padding. Control messages earn no credit. When credit runs out the field is omitted. There are no filler requests or delay timers. This accounting covers the padding itself. HTTP compression and TLS framing affect the actual byte count.

The IP address, port, opening TLS parameters, encrypted record sizes, traffic timing and connection lifetime remain observable. A direct IP connection has no hostname to send as SNI. Certificate exchange sizes can repeat. Matching the metadata of a Go TLS 1.3 request to an IP address does not establish equivalence to a browser or prevent network classification.

## Admission and reconnects

Admission uses memory and descriptor limits with an upper bound of 1,024 active flows. Device limits also apply across connections. Busy or denied destinations fail independently.

When an OPEN stalls without established streams, the client checks the gateway on the same connection. It uses the last successful gateway check as a round-trip estimate. The delay is four round trips bounded to 1–3 seconds, and the check gets eight round trips bounded to 3–5 seconds. Missing measurements use the longer window.

On an established TCP or UDP stream, traffic arms a shared timer. After three seconds without incoming data, the client gives the gateway twelve seconds to answer a HEAD request. Outgoing traffic alone cannot postpone the check. A successful check does not arm another timer. A path that fails while completely idle may go undetected until new traffic arrives.

Stalled OPENs and active streams share the check. The last caller to leave cancels it. The check only closes the socket on timeout with outstanding demand and no newer reply. A shortened check cannot retire a socket that now has an established stream. A slow destination alone does not trigger a reset. Each OPEN has a separate deadline of 12 seconds without established streams or 18 seconds with them.

A new OPEN can take a fresh connection while the current session is silent, even if the first OPEN after idle is still waiting for response headers. This requires a pending gateway check with no newer reply for three measured round trips, bounded to 1–3 seconds from the start of the check. No timer opens a connection on its own.

The first new caller gives the same address and interface up to three seconds to authenticate again. Concurrent callers share the decision. A reply on the original session cancels the attempt. If the caller cancels, another caller may take over. A network timeout leaves the original session in place. A failed handshake or changed port grant cannot publish a replacement.

After successful authentication, only new requests use the replacement. Any previously submitted OPEN stays on the original connection, even if its response is still pending. That connection closes on failure or when its last stream finishes. The client keeps at most one such connection and never maintains an idle spare.

A lost TCP connection ends all its streams. The next new destination can open a replacement connection. Existing TCP streams cannot migrate to a replacement.

A client may configure `alternate_remote` for the other address family on the same port. A missing route, refused connection or timeout on the first address allows trying the other family. With two addresses the first gets 1.5 seconds. The core remembers the working family for reconnects. Certificate and authorization errors stop the attempt. Both IPs need to appear in the gateway certificate.

## macOS host interface

Celare passes a connected Unix datagram socket on descriptor 3 to `continuity-core --managed-flows`. It owns the TUN, routing rules and DNS. The core receives one routed socket per destination using SCM_RIGHTS and rejects direct requests to port 53. No system routes or DNS settings are changed by the core.

The first stdin line is the client JSON with `interface` set to the physical network interface. The core emits `continuity-ready-v2` after startup and after each successful `check` line. Closing stdin stops the core. The readiness string and the `flow=1` profile switch are independent of the wire version.

### Changing the network interface

A managed core accepts three more commands on the inherited control pipe. They never appear on the gateway connection.

- `prepare NAME INDEX IP` binds a temporary connection to the named interface and index. The address must be the canonical literal of a configured endpoint. The port and in-memory certificate pins stay fixed. The core checks that exact endpoint without falling back, using the original TLS requirements and port grants. It replies `continuity-prepared-v1` after authentication. Ordinary requests continue on the current path throughout preparation.
- `abort` discards the candidate and returns `continuity-aborted-v1`. A candidate also expires after ten seconds.
- `commit` rechecks the interface and candidate, moves new requests to the prepared connection and retires the old one. It replies `continuity-committed-v1` without another network round trip. Existing streams on the old connection end. Applications must reconnect them.

A refused change returns `continuity-rejected-v1` and leaves the active path in place. The controller must recheck routes and pairing before committing. A lost commit reply leaves the outcome uncertain. Celare keeps both route scopes until cleanup in that case.
