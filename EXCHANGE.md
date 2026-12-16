# Continuity Exchange v2

Exchange is an experimental, single-session transport for one full-duplex
byte stream. It runs ordinary HTTP requests over QUIC and TCP. The client
and server can change connections without losing the in-memory session.
It is independent of the original paired-stream format. HTTP requests
carry application bytes directly. There is no embedded v1 connection.

## Components and trust

* `exchange.NewClient` accepts a pair of HTTPS round trippers.
  `exchange.NewDualClient` takes a pair per address in matching order.
  All paths must reach one server process, verify the same pinned
  certificate and present the same device identity. Each TLS connection
  also checks the selected IP against the server certificate. Keep
  connection pools private to one authenticated device.
* `exchange.Session` is an HTTP handler shared between the listeners.
  It accepts one session on one server process. All listeners require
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
   Race a HEAD request to `/{id}` on every configured path. The server reserves
   the session for that ID and peer. The first successful response permits
   the client to start. The ID alone grants no access.
2. The client sends PUT requests to `/{id}/{index}`, starting at zero.
   The server delivers bodies in index order. It returns 204 after each
   local write. An empty body half-closes that direction. A repeat with
   the same SHA-256 digest receives the same status. A conflicting repeat
   gets 409. The previous eight digests are retained.
3. Without a negotiated extension the opposite direction uses GET at the same indexes, starting at zero.
   A 200 response carries one nonempty body with an explicit length.
   202 means no data yet after two seconds. 204 signals end of stream.
   The client requests index N only after locally delivering N minus eight.
   This implicitly releases older output. One pending GET serves small
   exchanges. After an 8 KiB or larger reply, up to eight GETs overlap.
   When the oldest pending GET returns 202, the client cancels speculative
   requests and polls just the next missing index until data resumes.
   Only a locally delivered part moves the read cursor forward.
4. Requests use no-store. The maximum body is 128 KiB. Eight parts may
   be outstanding per session in either direction. Clients sharing a
   transport pool also share an adaptive upload allowance.
5. A network error permits one retry on a single-address configuration.
   With two addresses the client follows a concurrent successful switch
   first, then prefers the same transport on the other address, the
   remaining transport there and finally the other local transport.
   Each confirmed alternative can be tried once for that request or
   cursor. A delivered prefix resets the stream budget. When only the
   current path authenticated, the client can retry it once. A disabled
   path stays disabled. If the winning path is removed before a reserve
   opens, one pending candidate may still be tried. TLS verification
   remains mandatory. HTTP rejections terminate the transfer.
6. After both directions finish, DELETE at `/{id}` completes the trial.
   Server shutdown or loss of the final response can leave completion
   uncertain. Restarting a process discards the replay window. This is
   not a transaction protocol for external side effects.

## Interrupted exchanges

An authenticated opening response can advertise `Exchange-Abort: 1`.
After a failed exchange, the client can send one empty `POST /{id}/abort`
on a path that advertised support. It waits at most 500 ms and keeps the
original error. Canceling the parent stops the request.

The gateway looks up the session under the verified device certificate.
It cancels a matching session and acknowledges a repeated abort while its
closed ID remains in memory. An abort cannot open a connection, certify
delivery, or undo data already sent. An unreachable gateway still uses its
idle timeout. Older peers continue to use their existing cleanup behavior.

## Upload pacing

The pool starts with 64 KiB of unacknowledged bodies, shared across
sessions. The client initially reads up to 32 KiB per part. A client
without a shared path history starts with eight 8 KiB parts. A full
part acknowledged in under 500 ms can triple the next read, up to
128 KiB. A wait over two seconds can halve the read down to 8 KiB.
Shorter request timeouts reduce both thresholds proportionally.

The pool also estimates throughput from up to eight recent successful
upload receipts. It adds their bytes and measures from the earliest
dispatch, including network wait. This permits growth even when
round trips routinely take over 500 ms. The estimate can admit up to
four seconds of measured throughput. The hard pool ceiling is 1 MiB.
At the initial allowance, a receipt for at least 32 KiB confirms
recovery if it takes less than both four seconds and one eighth of
the request timeout. The pool then discards samples older than four
seconds from dispatch, or one third of the timeout if shorter. This
keeps a past stall from depressing the estimate after recovery.

The sender consumes ready receipts in sequence before the next read.
A full part can grow up to threefold into an existing allowance,
using at most half the pool per read. This does not multiply the
shared allowance. All charged parts still enter the same byte queue.

An idle pool starts at 64 KiB when a new flow arrives. A gap of
500 ms with no data in flight also resets the estimate on an existing
flow. Outstanding data can still take the full request deadline.

Admissions happen in request order before a request timer starts.
Canceling a waiter releases its place. If the allowance falls during
a read or the wait for admission, a larger body is split into ordered
parts. The last part retains any end-of-input indication. The opening prefix,
EOF and an isolated message of at most 1 KiB do not consume this budget.
With a managed prefix, the first two subsequent writes may share the same
1 KiB allowance. That lets a TLS client send its Finished and the first
small request without waiting behind an unrelated upload. If the pair
would exceed 1 KiB, the second write follows normal admission rules.
A burst of short writes can fill the allowance. In that case the
short request timer yields to the full deadline.
The first cursor GET can sit behind the same queued data. While the
uplink is busy, the initial wait for its response headers may use the
ordinary request deadline measured from dispatch. Valid headers restore
normal frame stall detection immediately. Retries and lease renewals
keep their own rules, even when the cursor still equals zero. When tracing,
`maxUploadQueueMs` measures the largest local wait for admission.
The queue can cost an extra round trip on a new high-latency link.

A half-close uses an empty PUT with the next part number. It can
overlap earlier data within the same eight-part replay window. The
gateway commits those parts before delivering the half-close. The
client waits for all their receipts, even if the EOF response arrives
first. An overlapping EOF uses the full request deadline.

Run the deterministic, concurrent and HTTP/2 socket tests with

```sh
go test -race -run 'TestUpload|TestConcurrent|TestSuperseded' ./exchange
UPLOAD_BUFFER_LAB=1 go test -race -run '^TestUploadBufferedWindow$' -count=1 -v ./exchange
UPLOAD_BUFFER_LAB=64 go test -race -run '^TestUploadBufferedWindow$' -count=1 -v ./exchange
```

The two socket tests pace TLS reads at 128 and 64 Kibit/s after
the initial authentication. Each includes a fast control.

## Continuous downloads

The client offers `Exchange-Download: cursor-1` on every opening HEAD.
The first authorized HEAD fixes the mode for that session. The server
echoes the selected value. A missing response header selects the original
block mode, including with older peers. Uploads and DELETE are unchanged.
Use `-blocks` together with `-v2 -mode check` to exercise the original
download path. The output field `streaming` reports the negotiated mode.

In cursor mode a GET to `/{id}/flow/{offset}` starts at the number of
bytes already written locally. The server sends an ordered series of
four-byte big-endian lengths and payloads of 1 to 32768 bytes. A zero
length is an idle heartbeat after two seconds. The reserved values
`0xffffffff` and `0xfffffffe` signal a clean half-close and a request
renewal respectively. A new upload part or an advance of the acknowledged
cursor refreshes the gateway lease. To avoid reopening an active
download, the server requests renewal after about 30 seconds without
such progress on other requests. Heartbeats and duplicate receipts do
not postpone renewal. A response ending without either marker is a
transport error.

A POST to the same path cumulatively acknowledges the committed prefix.
The sender accepts out-of-order acknowledgements and rejects offsets
beyond produced data. A GET also acknowledges its offset and may only
start within the retained range. The sender retains up to 1 MiB by
default in 32 KiB pages, then waits for credit. A gateway may allow a
sustained download up to 1.5 MiB after at least 2 MiB of confirmed
delivery and two fast credit updates following a gap at a full window.
Recent credit timing suppresses growth when the base window already
sustains about 45 Mbps.
The gateway budgets an extra 512 KiB per eight available session slots,
capped at 4 MiB across all devices. Each session owns its pages.

On a long, fast HTTP/3 path the gateway can lend more to a single
bulk download. With at least 1 MiB confirmed, a full buffer and at
least 224 KiB newly acknowledged within 55 ms, the grant can grow
by one 512 KiB step. The active sender must show a congestion window
of at least 1.25 MiB and larger than the buffer, a minimum RTT of
150 ms or more and a smoothed RTT within 5% of that minimum. This
path can use up to half of the extra budget, for at most 3 MiB total
per stream. The sender spreads writes over the measured round trip.
QUIC still controls congestion and packet pacing.

When another bulk download for that device is active, the next credit
starts draining the extra window. Sustained slow credit, a quiet response
without credit progress, or download EOF also retires the allowance.
Shrinking waits until unconfirmed data and a pending read fit in 1 MiB.
Closing the session releases any remaining allowance. Reducing the budget
limits new allocations without invalidating existing replay data.

The receiver sends a credit update at 256 KiB boundaries with up to four
updates in flight. While locally delivered bytes exceed the confirmed
offset by more than 1 MiB, it uses 512 KiB boundaries through 1.5 MiB
of delivery, then 384 KiB boundaries. The four outstanding updates
can then cover 1.5 MiB before a response arrives. A validated
POST or cursor GET response confirms all earlier offsets. An older,
already covered update can be skipped or lose its response without
forcing a path change. If an older update times out while a higher
cumulative update is already queued, the newer one can still finish.
This never advances confirmed credit or sends an extra request. A timeout
of the newest update or an explicit rejection still fails the transfer.

The client advances the cursor only after writing a whole frame to the
local endpoint. A truncated frame can be discarded and fetched again on
the selected retry path. A failed local write terminates the stream because a
partial write cannot be replayed safely. A resumed download must deliver
progress before another recovery attempt is possible. The stream survives
transport failure only while the original server session remains available.

### Previewing buffered data

For an HTTP/2 speed comparison the client sends `Exchange-Preview: 1`
on a cursor GET. The gateway sends at most 288 KiB before waiting for
a new HTTP/2 credit marked `Exchange-Preview: adopt` past the preview's
start. Only the winning reader sends this mark, after its first new
local delivery. A losing reader closes the response. The server can
ask the client to renew a paused preview after two seconds.

A gateway can advertise `Exchange-Preview: offset/1` on an authenticated
HTTP/2 cursor HEAD. A client with this capability can ask for a later
sample by adding `Exchange-Offset` to the preview GET. The URL still
acknowledges exactly the committed prefix. The header carries a positive
decimal byte distance of one to twelve 32 KiB pages. The client estimates
three receipt round trips of foreground progress, rounded down to pages.
For a measured 96 KiB window between one second and 1.5 seconds,
the client requests an offset only if that estimate spans at least
two pages. At 1.5 seconds and above the comparison starts at the cursor.
The server requires the gap and 192 KiB of sample data in its replay
buffer. It rejects an invalid offset with 400 and insufficient data
with 409, leaving credit unchanged in both cases.

The gateway echoes the exact offset and starts the response that many
bytes ahead. A missing, different, duplicate or unsolicited offset cannot
win. The original reader keeps sole ownership of the gap. After 192 KiB
the preview must have delivered its last 128 KiB fast enough to beat the
faster of the last two complete foreground windows. It can wait for the
gap to close only within its own deadline. Before a handoff the client
discards overlap, including progress made during this wait. A timeout,
EOF or cancellation on the foreground abandons any outstanding preview.
Only a complete local write advances the committed cursor.

A short burst can make a preview look faster than it is. The client
excludes the staged bytes and measures fresh delivery. If two successive
96 KiB windows each take over 1.5 times the original time per window,
the client can return to the authenticated original transport once.
The returned GET uses the latest committed cursor. A return never
reopens the destination.

### An address becoming reachable

A managed download can recover even if both transports on the second
configured IP were unreachable at startup. After a failed retry with
time remaining, the client can send a bodyless request for the existing
session's cursor on that IP. It uses the same protocol as the authenticated
stream. A successful receipt confirms credit only. A verified cursor
response is required to make the new path available for application data.

A new connection in the same pool can also establish that the old IP
has no local route and the other IP works. After half the retry budget,
up to four requests per pool can test that hint in parallel with a silent
retry. A download needs a complete frame to win this race. Both requests
share the original deadline. No additional target connection opens.

### Detecting incomplete frames

The receiver tracks silence and frame assembly separately. Each network
read advances the silence timer. The first byte of a frame header starts
a fixed assembly timer. Receiving more fragments of that frame leaves
its start time unchanged. A complete heartbeat clears both timers. The
watchdog pauses during local writes and while enqueueing credit updates.

On a first attempt with a shorter stall deadline, an unfinished frame
can trigger early recovery only when another authenticated path has
negotiated cursor downloads. The gateway client uses four seconds. The
receiver discards the uncommitted frame, resumes from the delivered
cursor and gives the retry its normal silence deadline. A lone path can
continue making slow progress. A blocks-only transport cannot serve as a
cursor reserve. This change requires no wire-format update.

A retry keeps the full request timeout (12 seconds in the packet client)
until a complete data frame reaches the local endpoint. With an early
deadline configured and another compatible path authenticated, this
also bounds assembly of a single incomplete frame on the retry. A
trickle of fragments cannot postpone it indefinitely. Exhausting the
deadline consumes the existing retry budget for that cursor.

On one managed address, two consecutive timeouts can leave a working
destination stranded. The client can return once to the first transport
if it delivered at least 1 KiB before its timeout and the second transport
timed out at the same cursor.

- When HTTP/3 went first, an HTTP/2 timeout can trigger the return.
- When HTTP/2 went first, HTTP/3 must also have delivered part of a data
  frame's payload. A header, heartbeat or silence alone does not qualify.
  The client discards the partial frame and requests the missing bytes
  over the original HTTP/2 connection. This can add up to 12 seconds
  if that connection is still stalled.

Both directions share the single fallback used for standby retirement.
A rejection, user cancellation or disabled return path ends the attempt.
The target session and committed offset stay the same.

On that return, after the first committed frame, four seconds of silence
still trigger recovery. A frame with at least 1 KiB of payload may take
up to eight seconds from its first header byte to assemble, capped by
the request timeout. Renewing on the same carrier keeps that limit. It
does not replenish the fallback.

After local delivery and credit enqueue, the next frame again qualifies
for early recovery. Headers and heartbeats do not move the cursor.
Local write errors still terminate the transfer without replay.

### When HTTP/2 is backed up

HTTP/2 streams share an ordered TCP connection. A large download on a
lossy link can hold up an unrelated receipt long enough to exhaust
both attempts. A managed client on one address can use a separate
HTTP/2 connection for an existing retry in two cases.

- A request times out and the session has no usable alternate.
- HTTP/2 stalls, HTTP/3 takes over and also stalls after delivering
  data. Each path must have delivered at least 1 KiB.

The pool opens that connection on demand for the same address, TLS
identity and network interface. It shares one extra connection across
affected exchanges. Its receive windows are 128 KiB per connection and
64 KiB per stream. These limit the data queued ahead of small replies
but can hold back a large transfer after congestion clears.

The existing request and retry limits still apply. The gateway sees
the same session ID and committed cursor or numbered upload part.
Healthy exchanges keep their original transport. A network change
invalidates the old pool's recovery decision.

### Overlapping a cursor read

For a stream that has already delivered data, `Client.HedgeFrames`
allows one additional GET at a time. Both relay clients enable it.
There are three reasons to overlap a read. They share one slot and
the same session ID, credit window and origin socket.

**Incomplete frame.** After half of the early deadline (two seconds by default) on an
incomplete frame, the client can request the last
committed offset at the same address. The other authenticated
transport is the default choice. This requires cursor support on both paths. Silence before
the first byte, local writes, idle time between frames and a zero
cursor do not qualify.

For the first overlap, [automatic rate measurement](GATEWAY.md#slow-transfers)
can shorten the delay to one eighth of the early deadline (500 ms by
default). This requires two consecutive windows of at least 96 KiB
each taking at least two seconds. The delay starts at the first fragment
of the next incomplete frame. The original deadline still applies.

**Missed heartbeat.** The gateway normally sends a heartbeat every
two seconds. With the default four-second stall threshold, a managed
stream can start a second GET while the first one remains open. The
reserve must already have authenticated and negotiated cursor delivery.

- On a single gateway IP, two consecutive 96 KiB windows below 250 ms
  each qualify a fast download. After 2.25 seconds of silence, it can
  try the other transport. A busy upload, a previous stall, a manual
  threshold or a change of network disables this early attempt.
- With two gateway IPs, 2.95 seconds of silence after delivery can
  trigger a GET over the same transport on the other IP.

A heartbeat clears the trigger. Local backpressure, ordinary idle
time, partial frames and an earlier overlapping GET disqualify it.
A speed comparison blocks this reserve while active.

A pending HTTP/2 GET or a GET to the other address uses the normal
retry deadline from dispatch. The client avoids queueing a second GET
behind the first on the same TCP connection. A QUIC attempt on the
same address keeps the original four-second stall threshold because
a new QUIC stream can make progress independently.

**Slow delivery.** A managed stream can also compare sustained delivery
with the other transport on the same IP. See [slow transfers](GATEWAY.md#slow-transfers)
for the trigger and proof required. Only the ordinary reader commits
bytes. The overlapping GET acknowledges the last committed cursor and
can stage up to 224 KiB of payload. A win drops every byte already
committed during the comparison, even across different frame boundaries.
A partial frame on the original stream counts toward its measured
progress but has yet to be delivered. The GET acknowledges only the
cursor it requested. Ordinary acknowledgments still cover bytes the
original reader committed while the GET was in flight.

The main reader keeps its stream. The extra GET can take over only if
the response passes the ordinary TLS and cursor checks and contains at
least one complete frame with new data. The watchdog serializes
this decision with finishing or abandoning the original read. The
ordinary reader processes the winning frame and owns all local writes
and acknowledgements. A heartbeat, partial frame or rejected response
cannot win. A faster primary cancels the extra GET. If neither completes
by the original deadline the ordinary retry policy still applies.

After a win, another overlap requires 224 KiB of new local delivery
from the winning cursor. This allows one 32 KiB frame of variation
between consecutive 256 KiB delivery boundaries. The staged frame
counts only when the local write succeeds. With a delivered prefix
of N positive bytes, the number of extra GETs for stalled frames
and missed heartbeats is bounded by
`1 + floor((N - 1) / 229376)`. The first loss spends this allowance
even across retries and renewals. The one optional speed comparison
adds at most one GET. If it loses, a later incomplete frame can still
get help. It cannot run alongside another overlapping GET.

After a win and the required progress, a later incomplete frame with
fewer than 1024 bytes including the header can start the reserve at
one quarter of the deadline (one second by default). A larger fragment
keeps the half-deadline delay. Neither case extends the deadline for
the original frame.

When both transports at this address have won a read in the last 30
seconds, the client compares the most recent time each took to produce
its first complete frame. It opens a new request on the current
transport if the other took at least twice as long and consumed at
least a quarter of the early deadline. This can recover a stalled
request on a healthy connection. A connection-wide outage still
uses ordinary failover at the original deadline. Samples are local
to the download, even when transports are pooled.

Outside a speed comparison the extra reader stages at most one
32 KiB payload plus its header.
Transport buffers and in-flight duplicate bytes may cost more. The
server retains the same bounded cursor window and opens no additional
origin connection. The overlap uses the existing cursor protocol.

Reproduce the partial-frame, heartbeat and backpressure cases with

```sh
go test -race -count=20 -run '^Test(PreviewGets|PreviewPost|ShiftedReturn|PreviewIdleScope|LateFamilyCursor|LateFamilyCredit|UploadBudgetReceiptBeforeAdmission)$' ./exchange
go test -race -count=20 -run '^Test(HedgeBudget|RepeatedRecovery|FrameRace|TrickleResume|DownloadWaits|CursorRetrySkipsLegacy|LivePartialFrame)$' ./exchange ./internal/link
```

The synthetic clock test drips one byte per second into a header or
payload. The loopback test uses mutually authenticated HTTP/3 and
HTTP/2 in both directions and a 350 ms test deadline. It interrupts
one frame after 256 KiB of committed data and checks over 2 MiB of
download data plus a separate upload for exact delivery.

## Repeatable loopback comparison

Run `python3 tools/latency.py dist/continuity` after building. Pass
multiple binary paths to use the same random input for each version.
The test uses disposable credentials and a loopback TCP bridge to
delay each direction by half the requested RTT. The bridge only passes
TCP, so each verified result must use HTTP/2. It does not model network
congestion, traffic filtering, UDP performance or a real Internet link.

Each JSON line contains an operation code. W warms the connection, P
measures a single-byte exchange, D receives a payload and U uploads it
for SHA-256 verification. The measured interval runs from opening the
local socket to receiving EOF. The separate client duration also covers
session teardown. Use `--size 8388608 --fragment 65536 --gap-ms 0` for
a large unpaced transfer. The default case uses 4 KiB writes separated
by a requested 1 ms pause. OS scheduling can increase this pause.

## What the measurements mean

`initialEchoMs` includes connection setup, the HEAD race and a one-byte
round trip in v2. `transferMs` includes the subsequent verified echo and
session completion. `echoMbps` divides one copy of the useful bits by
that interval. It is not a download speed test. `requests` counts HTTP
attempts passed to the transports. `retries` counts retry decisions, including
simulated failures. `samePathRetries` counts the subset that reused a
transport. Neither counts TCP retransmissions or QUIC recovery.
`h3Opened` and `h2Opened` record successful opening requests. With
`-cut`, `standbyOpenedAtCut` records whether another path had opened
when the test disabled the active one. With `-cut-address`, it counts
only paths on the other IP family. These historical flags do
not establish ongoing availability. If the exercise fails the checker
also emits a JSON summary on stderr before the ordinary diagnostic.

`-cut` disables whichever path is active after the first echo and cancels
its pending requests. A black hole without an explicit error will take
longer to detect. The first response does not predict sustained bandwidth.
Two transports to one IP can fail together. The dual-address test removes
both transports at that address without altering OS routes.

## Dual-address test

Generate the server identity with both IPs using `-ips 127.0.0.1,::1`
(the local default). With the sample keys from the README, start the
server in one terminal and run the check in a second terminal.

```sh
./dist/continuity-check -v2 -mode serve -id .local/server -peer .local/client.pem -alternate '[::1]:18443'
./dist/continuity-check -v2 -mode check -id .local/client -peer .local/server.pem -alternate '[::1]:18443' -cut-address -mib 3
```

The default primary pair uses IPv4. The alternate endpoint shares a
port number across TCP and UDP. The first verified response can come
from either family. After the initial echo, `-cut-address` cancels the
winning address's pending requests and disables both paths there.
A successful migration must report the expected `verifiedBytes` and a
`lastFamily` different from `droppedFamily`. `ipv4_h2`, `ipv4_h3`,
`ipv6_h2` and `ipv6_h3` report which opening requests succeeded. Repeat
with only `-cut` to test a single disabled path. Restart the checker
server for each run. Fault injection affects only the test session.

## Exposure and limits

HTTP/3 uses UDP and HTTP/2 uses TCP. The observer can see the server
address, port, timing, traffic volumes and handshake characteristics.
Parallel connections, repeated requests and polling have characteristic
patterns. The test performs no cover traffic or browser impersonation.
The server can read requests and data. Keep access logs private and
avoid recording session URLs, identity files, headers or payloads.

The separate [gateway](GATEWAY.md) manages concurrent Exchange sessions
and offers application access over TCP or SOCKS5. Its optional
[UDP extension](GATEWAY.md#optional-udp) uses separate HTTP/3 datagrams
without Exchange replay or stream recovery. There is no TUN,
general UDP forwarding or system routing. Network filtering resistance
has not been measured. Use the component only in a controlled test.

## Combined opening

A gateway that supports a combined opening advertises `Exchange-Start: prefix-1`
in the response to a cursor-mode HEAD. A gateway can also advertise both
opening and cursor headers on an authorized HTTP/2 ordered packet grant.
The managed client remembers that hint only on the same verified TLS 1.3
stream transport. It still requires a fresh target acknowledgement.
An older gateway can supply the hint on a later cursor-mode HEAD.

For HTTP/3 a managed client can add `Continuity-Exchange: first-1` to the
ordered packet HEAD. A compatible gateway echoes the offer together with
the cursor and opening headers. Only the winning connection can be used,
after the client validates the request, the full grant, its port policy,
the pinned TLS 1.3 identity and the negotiated HTTP/3 connection. A grant
does not open a target or teach the device pool that a target is reachable.

Initially the client can reuse this connection for two sequential TCP/443
flows started within three seconds of the grant. There must be local
bytes ready and no other preferred, healthy path. No extra packet checks
are sent to obtain this hint. The first UDP flow ends reuse. If a TCP
flow still owns the connection, it keeps its stream and UDP gets another
connection. A failed combined opening or a retry retires the hint. A
canceled final credit after delivery leaves the connection available.

In automatic mode a verified close can extend this offer to one more
flow on the same connection. It requires at least 1 MiB of uninterrupted
delivery at 5 Mbps or faster without a recent faster alternative. The
extension expires three seconds after the last delivery. No extra
probe or keepalive is sent. A renewed connection that falls silent
can use a previously authenticated HTTP/2 path even if its current
opening is still pending. The client cancels the outstanding HEAD
before requesting the existing stream at its committed offset.
A refusal remains final.

After a confirmed opening, a completely silent response can resume on
a fresh transport at the last committed cursor. The normal upload and
download limits still apply.

The client keeps ordinary target capabilities for up to one minute in the device pool.
An interrupted opening invalidates its old hint. The next verified HEAD
can restore it. On an eligible connection the client can
send a POST to `/{id}` with the same target and cursor headers as a HEAD,
the start header, and 1 to 16384 bytes with a known content length.
There is one POST on the selected path. Other paths still open with HEAD.
The server checks the same peer, destination and session quota as for HEAD.

The gateway commits the body as upload part 0 using the existing digest
window, flushes status 200 and both negotiated headers, then streams
cursor frames from offset 0. A web target also requires the normal
connection acknowledgement. The client starts subsequent uploads at
part 1. A lost opening response permits HEAD and PUT of the identical
part 0 under the same ID. A truncated body resumes with the usual cursor.
A rejection or missing confirmation terminates the operation. This uses
authenticated TLS with normal handshake verification. The usual replay
window and process lifetime limits apply.

The first response can use an earlier timeout once another authenticated
path confirms the same target, cursor and opening versions. The timeout
tracks twice the elapsed opening time, bounded to 450–1200 ms and capped
by the configured deadlines. Without a matching standby, the request
keeps its full timeout. A local cancellation does not penalize a path.
