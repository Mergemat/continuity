# Flow/1

One authenticated QUIC connection carries independent HTTP/3 streams. Each stream represents a TCP connection or UDP association to one numeric destination. All streams share congestion control and the underlying network path.

## Establishing a connection

Peers require TLS 1.3, ALPN `h3`, a supported hybrid ML-KEM group, and pinned leaf certificates in both directions. The client verifies the gateway IP against the server certificate. Session tickets and early data are disabled.

The client sends `HEAD /flow` with `Continuity-Flow: 1`. Optional `Continuity-UDP: 1` and `Continuity-Ports: 1` request UDP and extended port grants. A successful response has status 204 and echoes the selected headers. Additional ports appear in `Continuity-TCP-Ports` and `Continuity-UDP-Ports`. The client checks HTTP/3 extended CONNECT support and, for UDP, datagram support. It rejects changes to the granted port sets for the lifetime of the core.

A health check repeats the authenticated HEAD on the existing connection. It opens no destination.

## Opening a destination

The client sends extended CONNECT to `/flow` with protocol `continuity-flow` and the same capability headers. The first reliable record has a 20-byte payload.

| Offset | Size | Value |
| --- | --- | --- |
| 0 | 1 | Version 1 |
| 1 | 1 | Bit 0 selects UDP, bit 1 selects IPv6, remaining bits zero |
| 2 | 2 | Destination port in network byte order |
| 4 | 16 | IPv6 address or IPv4 followed by 12 zero bytes |

The gateway checks each request against the device certificate, destination policy, and available capacity before dialing. It sends status 200 with `Continuity-Flow: 1` after opening the destination. The client can send one reliable record of up to 2,048 payload bytes alongside OPEN. It waits for the response before sending more, keeping connection credit available for other destinations. It never retries a submitted OPEN or replays application bytes.

## Moving data

Every record starts with two unsigned 16-bit network-order integers. The first counts the entire record, including this four-byte header. The second counts payload bytes. The remaining bytes are padding. Payloads must be nonempty. A record can occupy at most 16,375 bytes, or 256 bytes for OPEN. Each direction shares a padding allowance of 2,048 initial bytes plus one byte earned per eight unpadded record bytes, capped at 8,192 available bytes.

- TCP transfers use ordered records. FIN ends just the sender's direction. An incomplete record fails that stream.
- UDP transfers preserve packet boundaries up to 2,048 payload bytes. The first packet in each direction uses the reliable stream. After acceptance, packets fitting a 1,088-byte record can use HTTP/3 datagrams bound to that stream. Larger packets and local datagram size rejections use the reliable stream. Packets can arrive out of order. The sender drops empty and oversized packets.

## Failure behavior

Admission uses memory and descriptor limits with an upper bound of 1,024 active flows. Device limits also apply across connections. Busy or denied destinations fail independently. A lost QUIC connection ends all its streams. The next new destination can open a replacement connection. Existing TCP streams cannot migrate to a replacement.

A client may configure `alternate_remote` for the other address family on the same port. A missing route or a timeout on the first address allows trying the other family. With two addresses the first gets 1.5 seconds. The core remembers the working family for reconnects. Certificate and authorization errors stop the attempt. Both IPs need to appear in the gateway certificate. There is no TCP transport fallback when UDP is unavailable.

## macOS host interface

The supervisor passes descriptor 3 to `continuity-core`. Use `--managed` for a packet device or `--managed-flows` for a Unix datagram control socket that receives routed sockets. The first stdin line is the client JSON with `interface` set to the physical network interface. The core emits `continuity-ready-v1` after startup and after each successful `check` line. Closing stdin stops the core.

In packet mode, `dns_https_ip` configures an HTTPS resolver with a matching IP certificate. The core handles queries to `192.0.2.53` and `2001:db8::53` on port 53. Set `dns_link_local` to add `169.254.10.1`. In routed socket mode the supervisor owns DNS.
