# Continuity Exchange v2

Exchange is an experimental, single-session transport for one full-duplex
byte stream. It runs ordinary HTTP requests over QUIC and TCP. The client
and server can change connections without losing the in-memory session.
It is independent of the original paired-stream format. HTTP requests
carry application bytes directly. There is no embedded v1 connection.

## Components and trust

* `exchange.Client` accepts two HTTPS round trippers. The caller supplies
  the addresses and TLS configuration. Both must verify the same pinned
  server and use the same client identity. Never share either connection
  pool with untrusted callers.
* `exchange.Session` is an HTTP handler shared between the listeners.
  It accepts one session on one server process. Both listeners require
  mutually authenticated TLS 1.3 with the same pinned client. The handler
  additionally checks the verified client certificate on every request.
* Both sides own one `exchange.Endpoint`. It supports independent shutdown
  of writes and must unblock reads and writes when closed. Set a finite
  context deadline and always close the server session.
* `continuity-check -v2` supplies the two transports, caller-side pinning,
  an in-memory echo endpoint and hash verification. It connects to no
  third-party destination. Use temporary identities for lab trials.

## Request and recovery rules

1. Generate 16 random bytes as a lower-case hexadecimal session ID.
   Race a HEAD request to `/{id}` on each transport. The server reserves
   the session for that ID and peer. Either successful response permits
   the client to start. The ID alone grants no access.
2. The client sends PUT requests to `/{id}/{index}`, starting at zero.
   The server delivers bodies in index order. It returns 204 after each
   local write. An empty body half-closes that direction. A repeat with
   the same SHA-256 digest receives the same status. A conflicting repeat
   gets 409. The previous eight digests are retained.
3. The opposite direction uses GET at the same indexes, starting at zero.
   A 200 response carries one nonempty body with an explicit length.
   202 means no data yet after two seconds. 204 signals end of stream.
   The client requests index N only after locally delivering N minus eight.
   This implicitly releases older output. One pending GET serves small
   exchanges. After an 8 KiB or larger reply, up to eight GETs overlap.
   When the oldest pending GET returns 202, the client cancels speculative
   requests and polls just the next missing index until data resumes.
   Only a locally delivered part moves the read cursor forward.
4. Requests use no-store. The maximum body is 128 KiB. Eight parts may
   be outstanding in either direction. Client reads start at 32 KiB,
   double on a full read acknowledged in under 500 ms and halve after
   two seconds, down to 16 KiB. These thresholds are experimental.
5. On a network error the client retries the affected request once on
   the other transport. A successful retry updates the preferred path.
   Rejected HTTP requests fail the transfer. Both transports require
   certificate verification on every new connection.
6. After both directions finish, DELETE at `/{id}` completes the trial.
   Server shutdown or loss of the final response can leave completion
   uncertain. Restarting a process discards the replay window. This is
   not a transaction protocol for external side effects.

## What the measurements mean

`initialEchoMs` includes connection setup, the HEAD race and a one-byte
round trip in v2. `transferMs` includes the subsequent verified echo and
session completion. `echoMbps` divides one copy of the useful bits by
that interval. It is not a download speed test. `requests` counts HTTP
attempts passed to the transports. `retries` counts switches attempted
for individual requests, including simulated failures. They do not count
TCP retransmissions or QUIC recovery.

`-cut` disables whichever path is active after the first echo and cancels
its pending requests. A black hole without an explicit error will take
longer to detect. The first response does not predict sustained bandwidth.
Two paths to one IP can fail together. If one path is unavailable, the
other can still start a trial, but there is no remaining redundancy.

## Exposure and limits

HTTP/3 uses UDP and HTTP/2 uses TCP. The observer can see the server
address, port, timing, traffic volumes and handshake characteristics.
Parallel connections, repeated requests and polling have characteristic
patterns. The test performs no cover traffic or browser impersonation.
The server can read requests and data. Keep access logs private and
avoid recording session URLs, identity files, headers or payloads.

The separate [gateway](GATEWAY.md) manages concurrent Exchange sessions
and offers application access over TCP or SOCKS5. There is no TUN,
general UDP forwarding or system routing. Network filtering resistance
has not been measured. Use the component only in a controlled test.
