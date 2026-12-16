# Experimental wire format

All values are inside TLS. Each peer verifies both TLS 1.3 handshakes,
requires an authorized client identity and checks that the two connections
have the same peer leaf certificate and verified chains. The check command
additionally pins the exact configured leaf in both directions. The library
expects the caller to configure correct trust policy and endpoint pairing.

For the primary and standby, in that order, derive 32 bytes with the
[TLS exporter](https://www.rfc-editor.org/rfc/rfc8446#section-7.5) using
the label `EXPORTER-Continuity-v1` and an empty context. Let B be the SHA-256
digest of the concatenated outputs. The connection order matters. Both
modes require dedicated sockets, use big-endian integers, and close the
sockets when the transfer ends. Select a mode out of band.

## Interactive mode

Each side sends SHA-256 of the ASCII string `continuity-duplex-v1`, a zero
byte and B concatenated. Both paths carry this proof. A side waits for
the matching proof before sending application data on a path.

| Field | Size | Value |
| --- | --- | --- |
| Sequence | 8 bytes | Data number starting at 1, or cumulative committed number for an ACK |
| Length | 4 bytes | 1–65,536 for data, 0 for half-close, 0xffffffff for an ACK |
| Body | Length bytes for data | Empty for half-close and ACK |

* Each direction has an independent sequence and at most 16 outstanding
  records. Acknowledgements follow local delivery. Half-close ends one
  direction and lets responses continue in the other.
* A network failure or a lack of acknowledgement progress retires the
  primary. The standby sends its current cumulative ACK, which can be zero,
  and replays outstanding records in order. Between records the sender
  processes queued acknowledgements and local delivery completions. If
  the peer acknowledges data from the primary, replay skips those records.
  A frame following the standby proof instructs the other side to switch.
  Migration is one-way. There is no automatic replacement of a lost standby.
* The receiver retains the last 16 record digests. An identical replay
  cannot enqueue a second local write. A sequence gap, conflicting payload,
  oversized window or acknowledgement of unsent bytes is an error.
* Idle connections are not probed. The next write can discover an outage.
  Backpressure at the local consumer can also delay acknowledgements.
  Callers must set a context deadline and provide an endpoint whose Close
  unblocks outstanding operations. Timeouts should account for measured
  latency and loss. No fixed timeout is optimal for every link.

### HTTP/2 carriage

`BridgeHTTP2` uses two separate TLS connections with ALPN `h2`. Each
connection carries a single streaming POST to `/` with status 200.
Request and response both carry `application/octet-stream`. The server
flushes its response headers before reading the request body. Both
directions can then exchange proofs and frames. The authenticated
connection pair supplies the same exporter inputs as raw mode.

Prefix the selected interactive proof label with `http2-` before hashing.
HTTP DATA boundaries have no framing significance. Side-specific
half-close records remain inside the stream. Once both directions have
finished and the peer has acknowledged all records, the server ends the
response. This allows HTTP/2 to send the final acknowledgement before TLS
teardown. The client waits for the response to end and closes its socket.
The server allows up to one path timeout for the client to do so. A stream
ending with an outstanding record still counts as a failed path. Each
connection is dedicated to this trial. The diagnostic requires end-to-end
TLS and retires both connections on failure or completion.

### Optional padding

Both ends select padding before connecting. With padding enabled, replace
the interactive proof label with `continuity-duplex-padded-v1`, retaining
the zero byte and B. A label mismatch fails before application delivery.
There is no automatic retry with a different mode.

For each proof or frame of L bytes, including its header, sample a fresh
integer R uniformly from 0 through 127. Append one byte containing R
and then `127 - (L mod 128) + R` zero bytes. Send the complete message
inside TLS. A retransmission samples a new R. The receiver validates
the offset and the zero bytes before accepting the message. Neither the
length field nor the replay digest includes padding. The largest suffix
is 255 bytes. TLS can split a message into multiple records.

## Finite stream mode

The earlier `Send` and `Receive` API is retained for finite, one-way
transfers. It sends B as the first bytes on each used path. The record
header matches interactive data and termination frames. The receiver
acknowledges each record with an eight-byte sequence. The sender may read
ahead to fill a window, so use Bridge for request/response protocols.

## Failure boundaries

The receiver must stay alive through failover. A partial local write is
terminal. Loss of both paths can leave a written prefix or an uncertain
final acknowledgement. Exactly-once processing by the destination is
outside this protocol. A network observer can still see addresses, packet
sizes, timing and TLS handshakes. There is no claim of resistance to
traffic classification. The check server is intended for isolated trials.
