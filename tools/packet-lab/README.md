# Temporary packet gateway

This opt-in test runs the macOS packet core against a disposable gateway.
The gateway accepts one pinned device and terminates two synthetic targets
inside its process. Only the gateway link crosses the network. The
application stack uses a private datagram socket pair. It does not change
host routes, DNS, packet devices or an active VPN.

See [measured trials](TRIALS.md) for upload, reply repair and ordered
delivery results, and [selective recovery](SELECTIVE.md) for the latest
three-way comparison. [High-rate bursts](BATCH.md) and [receive queues](QUEUES.md)
report deadline counts and local drops. See [timed replies](DIRECTION.md)
for relative delay in each direction, [gateway timing](GATEWAY-UDP.md)
for reply queues on Linux and [paced carriers](PACED.md) for the
100-packet/s comparison. The [second route](SECOND.md) repeats that test
with Linux socket drop counters and adds six download checks.
[Seeded synthetic loss](LOSS.md)
and [sender history](RATE.md) cover retry cost and restoration delay
under repeatable loss patterns.

## Local smoke test

From the repository root on macOS, run

```sh
make build
sh tools/packet-lab/loopback.sh
```

Set `LAB_PORT` to a free TCP and UDP port above 1023 if 48723 is busy.
The script uses both loopback families, makes new credentials and removes
its private working directory on exit.

## Compare download transports

On macOS use the loopback fixture to check the comparison itself.

```sh
CONTINUITY_LAB_RECOVERY=throughput sh tools/packet-lab/loopback.sh
CONTINUITY_LAB_RECOVERY=throughput CONTINUITY_LAB_FIRST=h3 sh tools/packet-lab/loopback.sh
```

For a remote trial run this command between steps 3 and 5 below with
a fresh gateway and no injected faults.

```sh
CONTINUITY_THROUGHPUT_LAB="$work/profile.json" \
go test -count=1 -timeout=420s -v -run '^TestLabThroughput$' ./internal/link
```

This exercises Exchange directly over the primary address. The packet
device, application TCP stack and route selection are outside this test.
Each session downloads 640 KiB of synthetic payload and checks the
challenge, both SHA-256 digests, EOF and successful close. The default
order is HTTP/2, HTTP/3, automatic, HTTP/3, HTTP/2, automatic. The
transport pool is shared and each mode has independent rate history.
Later sessions can benefit from warm connections.

Set `CONTINUITY_LAB_FIRST=h2` or `h3` for three automatic sessions instead.
Only the first opening handshake is constrained. Both transports remain
available for data recovery. The other two sessions start freely.
`total_ms` runs from opening to EOF, excluding DELETE. `ack_ms` ends
at the challenge response, and `body_ms` covers the remaining time.
`mbps` uses total time. `bulk` counts early overlapping reads after
slow windows and `hints` counts delayed opening requests.

## Remote route test

Use a gateway you administer. A bound uplink exposes the source address
to that host. The access network can observe the destination, timing
and traffic volume. This fixture cannot establish resistance to traffic
classification or explain why a route is unavailable.

1. Make a new private working directory on each machine with mode 0700.
   Set `umask 077`. On macOS build with `make build`, then run
   `dist/continuity keygen -id "$work/client"`. Transfer only
   `client.pem` to the server over an authenticated channel.
2. Build the test command from the same checkout with
   `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o packet-lab ./tools/packet-lab`
   for Linux amd64, adjusting the architecture as needed. Run the binary
   as an unprivileged user with unused explicit IP and port pairs.
   Omit `-alternate` for a single listener. Both TCP and UDP must be
   available on each chosen address.

   ```sh
   ./packet-lab -id "$work/server" -peer "$work/client.pem" \
     -listen "$primary" -alternate "$secondary"
   ```

3. Copy the newly generated public `server.pem` back over the authenticated
   channel. Keep both private keys on the machines that created them.
   In a private JSON file supply absolute paths, your actual interface
   and the matching gateway endpoints. Example addresses are placeholders.

   ```json
   {
     "identity": "/private/lab/client",
     "server_certificate": "/private/lab/server.pem",
     "remote": "[2001:db8::1]:48723",
     "alternate_remote": "192.0.2.1:48723",
     "interface": "en0",
     "udp": true,
     "extended_ports": true,
     "stats": true
   }
   ```

4. From the repository root, run

   ```sh
   CONTINUITY_CORE_BINARY="$PWD/dist/continuity-core" \
   CONTINUITY_PACKET_LAB="$work/profile.json" \
   CONTINUITY_LAB_TRANSFER=1 \
   go test -v -count=1 -timeout=90s -run '^TestLabRoute$' ./cmd/continuity-core
   ```

   The UDP test logs zero-based missing indices and the longest run of
   consecutive misses at its deadline. A passing test can still have
   missing replies. Compare the counts with the final UDP core summary.

5. Stop the lab and remove the disposable files on each host. The
   gateway lifetime is limited to 15 minutes. A normal exit removes its
   key and certificate. A crash may leave those files behind.

## Reading a run

Use only the temporary profile. The test sends no user data. The two
public literals in the harness are intercepted by this gateway's custom
dialers and map exclusively to local sockets. The TCP exchange returns
a 32-byte random challenge, upload digest, random reply and reply digest.
Both SHA-256 digests, exact sizes and EOF must match. A TCP summary with
`ok=false` after a successful payload check fails the run separately.
The 8192-byte probe always runs. Omit `CONTINUITY_LAB_TRANSFER` to skip
the additional 2 MiB download and 512 KiB upload.

Each run also sends 45 random UDP payloads at 75 ms intervals cycling
through 32, 1200 and 1350 bytes. It counts each matching echo once over
6.5 seconds. An invalid echo or zero replies fails the test. Partial
delivery is recorded even on a passing run. Missing echoes may reflect
either direction, startup, buffering or a missed deadline. The first
arrival time and the RTT of the earliest sent packet with a reply can
differ. See [route trials](RESULTS.md) for one measured example.

## Upload trials

```sh
CONTINUITY_LAB_RECOVERY=upload sh tools/packet-lab/loopback.sh
CONTINUITY_LAB_RECOVERY=upload-batch sh tools/packet-lab/loopback.sh
```

The first uses two consecutive 256 KiB uploads in one managed core.
The second starts three 128 KiB uploads together. Both use the packet
stack, automatic transport selection, and a synthetic target. Each
transfer must return the correct challenge and digest and finish
cleanly. The three completion times in a batch can be out of order.
Use the same recovery settings with the remote route test above.

To isolate the upload algorithm on one transport, omit the packet
stack and constrain both logical client paths to the same transport.
Choose `h2` or `h3` explicitly. A zero-byte transfer validates the
connection before measurement. Timing includes opening, half-close,
the verified 96-byte receipt and final session deletion.

```sh
CONTINUITY_LAB_RECOVERY=upload-path CONTINUITY_UPLOAD_PATH=h2 sh tools/packet-lab/loopback.sh
CONTINUITY_LAB_RECOVERY=upload-path CONTINUITY_UPLOAD_PATH=h3 CONTINUITY_UPLOAD_BATCH=1 sh tools/packet-lab/loopback.sh
```

For a separate private gateway use the same path and batch settings
with `CONTINUITY_UPLOAD_LAB="$work/profile.json" go test -run
'^TestLabUpload$' -v -count=1 -timeout=480s ./internal/link`.
Each run uses a fresh pool. A retry can replace a failed connection
but stays on the selected transport.

## UDP direction and repair trials

```sh
CONTINUITY_LAB_RECOVERY=udp-check sh tools/packet-lab/loopback.sh
CONTINUITY_LAB_RECOVERY=udp sh tools/packet-lab/loopback.sh
CONTINUITY_LAB_RECOVERY=udp-repair sh tools/packet-lab/loopback.sh
CONTINUITY_LAB_RECOVERY=udp-retry CONTINUITY_LAB_BURST=fast CONTINUITY_LAB_DRAIN=1 sh tools/packet-lab/loopback.sh
CONTINUITY_LAB_RECOVERY=udp-stream CONTINUITY_LAB_BURST=fast sh tools/packet-lab/loopback.sh
```

The first command omits probe 7 before sending and ignores valid echo
25 after receipt. It requires exactly those omissions and is meant
for loopback only. The other modes have no injected omissions. For
the remote procedure select `udp`, `udp-repair`, `udp-retry` or
`udp-stream` in `CONTINUITY_LAB_RECOVERY`. Explicit modes replace any
delivery flags in the fixture and require a matching report from the core.
Set `CONTINUITY_LAB_BURST=1` to shorten
the interval to 25 ms and the observation deadline to 4.25 seconds.
With `CONTINUITY_LAB_BURST=fast` a separate untagged 32-byte echo
must complete within five seconds. After a 550 ms pause, the test
sends the 45 tagged probes at 5 ms intervals with a 3.35 second
observation deadline. The warmup counts in the core's UDP statistics
only. It is excluded from the receipt and reported RTTs.

Add `CONTINUITY_LAB_DRAIN=1` to a tagged fast burst to collect late replies
separately until all replies arrive or ten seconds elapse from the start
of the burst. The client still requests the TCP receipt after its first
observation window, and late arrivals cannot change the initial result.

A random 24-byte run ID links the probes to a receipt fetched over
the private TCP target after the UDP window. The lab keeps three
bitmaps per run for at most 64 runs. A missing receipt fails the
test. The service retains no application payloads.

* `before_echo` lists requests absent at the echo service at query time.
* `echo_write_failed` lists requests without a successful echo write.
* `after_echo` lists successful local echo writes without a matching
  client reply by its deadline. This includes downstream gateway work,
  fragmentation, transit and late arrivals.
* `duplicate_requests` lists indices observed more than once by the service.

These boundaries do not isolate a particular network hop or require
synchronized clocks. Only synthetic lab runs carry probe identifiers.

## Longer UDP batches

```sh
CONTINUITY_LAB_RECOVERY=udp-retry CONTINUITY_LAB_INTERVAL_MS=1 sh tools/packet-lab/loopback.sh
CONTINUITY_LAB_RECOVERY=udp-retry CONTINUITY_LAB_INTERVAL_MS=40 CONTINUITY_LAB_TIMED=1 sh tools/packet-lab/loopback.sh
CONTINUITY_LAB_RECOVERY=udp-stream CONTINUITY_LAB_CARRIER=h2 CONTINUITY_LAB_BURST=fast sh tools/packet-lab/loopback.sh
```

The first two commands select a 720-probe batch with a fixed interval
of 1, 2, 5, 10, 20 or 40 ms. Choose any of the four delivery modes
without injected omissions. Leave `CONTINUITY_LAB_BURST` and
`CONTINUITY_LAB_DRAIN` unset. After the same warmup and 550 ms pause,
the client sends indexed 960-byte probes on an absolute schedule.
When more than two intervals behind the next deadline it resets the
schedule. The actual offered payload rate uses the first and last
send times. It excludes network overhead.

The client counts replies within 500, 1,000 and 2,000 ms of each
send. Collection ends four seconds after the last write. A single
authenticated TCP query reads 16 groups of 45 receipt bits together
and frees their slots. The service discards late arrivals from the
last four consumed batches. A table overflow invalidates the report.
Duplicate requests or replies, invalid payloads, inconsistent counts
and an empty batch fail the test. A partially delivered batch can pass.

With `CONTINUITY_LAB_TIMED=1` the echo process stamps two elapsed times
in the synthetic payload. The client verifies every remaining byte.
For each matched probe it computes the server read time minus the client
send time and the client arrival time minus the server pre-write time.
It subtracts each direction's smallest difference in this run. That
removes a constant clock offset, assuming negligible drift during the run.
The extra delay includes queuing and scheduling on both hosts. It has
no absolute one-way time interpretation. Service time measures the gap
between the two echo process samples. It excludes the socket write,
the surrounding relay and all unanswered probes. Results use nearest-rank
percentiles in microseconds. The wire protocol and normal traffic are
unchanged.

For server-side measurements set `CONTINUITY_LAB_GATEWAY_STATS=1`
on loopback, or pass `-udp-stats` to the temporary gateway. The
[gateway timing log](../../GATEWAY.md#gateway-udp-timing-logs)
counts both warmup and measured packets. On macOS the kernel receive
age is unavailable. On Linux, check the number of timestamped samples
before interpreting a zero age. The gateway also reports kernel socket
drops on supported Linux sockets. After overload, send a fresh probe and
read its result to give the kernel a chance to report earlier drops.
Wait at least one full reporting interval
after the run or capture the final flush when shutting down.

To compare reply queue sizes on the gateway use `-reply-buffer-kib`
with `0` (the untouched system default), `32`, `64`, `128` or `256`.
This changes only the connected socket receiving synthetic replies.
The kernel can cap or scale the requested size. Keep the client and
other sockets fixed while comparing timing and delivery counts.

The third command restricts ordered delivery to HTTP/2. For either a
fast burst or a batch in `udp-stream`, `CONTINUITY_LAB_CARRIER=h2` or
`h3` requires the corresponding report. A remote test also needs
`-stream-carrier h2` or `-stream-carrier h3` on the temporary server.
The fixture restricts ordered openings and resumes too. A rejected
carrier change can therefore end the flow. Leave both settings empty
to test automatic selection and handover.

To build the three [queue variants](QUEUES.md) locally with Go, Python 3
and macOS signing tools, choose a new output directory.

```sh
work=$(mktemp -d)
sh tools/packet-lab/queue-variants.sh "$work/queues"
for mode in stock short wide; do
    CONTINUITY_CORE_BINARY="$work/queues/continuity-core-$mode" \
    CONTINUITY_LAB_RECOVERY=udp-retry CONTINUITY_LAB_INTERVAL_MS=5 \
    sh tools/packet-lab/loopback.sh
done
```

These overlays affect the selected test binaries only. Remove the
temporary directory after testing.

## Incomplete frame recovery

On macOS, the following isolated test starts a gateway with
`-partial-frame` and replaces the usual UDP and TCP suite with one
512 KiB download through the managed packet core.

```sh
CONTINUITY_LAB_RECOVERY=check sh tools/packet-lab/loopback.sh
```

For a remote comparison, start the disposable server in step 2 with
`-partial-frame`. In step 4 set `CONTINUITY_LAB_RECOVERY=check` for
the current core. For a pre-recovery core, set
`CONTINUITY_LAB_RECOVERY=baseline` and point `CONTINUITY_CORE_BINARY`
at the older executable. Use the same current test harness for both.
Run one client at a time. Confirm one `partial-frame h2` or
`partial-frame h3` line per injected fault on the server. Compare it
with the client summary's `lastPath` on a single-address route.

The fixture waits for at least 256 KiB of framed payload on the initial
download, then flushes one byte every 250 ms for 36 bytes before
releasing the rest of that frame. A positive resume cursor bypasses the
fault. The baseline must take at least nine seconds and finish without
retrying. The recovery test requires both transports to authenticate.
It accepts one incomplete-frame timeout followed by a retry, or one
winning overlapping read with no timeout or retry. Set
`CONTINUITY_LAB_RECOVERY=hedge` to require the latter. All modes require
the exact reply, matching digest, EOF and a successful core summary.
Each download has a 20 s application deadline. Startup failures are
separate from recovery failures. A normal probe without bulk transfers
stays below the injection threshold.

For TCP downloads, `longest_read_ms` reports the longest single blocking
read of the application payload. `after_bytes` gives the payload offset
when that read began. This excludes the challenge, digest and EOF.
A wait may span a retry and several network operations. Compare it with
`maxFrameReadMs`, which covers just one protocol frame. Connection startup
and the challenge are measured separately by `ready_ms` and `ack_ms`.

## Repeated stalls in one stream

To exercise twelve interruptions in one download on macOS, run

```sh
make build
CONTINUITY_LAB_RECOVERY=repeat sh tools/packet-lab/loopback.sh
```

This uses one loopback address with HTTP/2 and HTTP/3. The temporary
gateway's `-repeat-frames` option delays one frame after each 256 KiB
boundary. A replacement GET starts with the next boundary after the
requested cursor. The test checks a 3200 KiB reply with a 70 s deadline,
the final digest and EOF, twelve winning reserve reads and no serial
retries. With four-second stall detection, expect roughly 13 seconds on
loopback. The first reserve starts after two seconds and later trickles
qualify after one second. A slow reserve can miss this
strict performance target even if the full payload verifies. Check the
payload and clean-close results separately.

To test a cut followed by two stalled headers using the Celare driver,
run the following from a compatible Celare checkout on macOS, adjusting
the path to Continuity.

```sh
CONTINUITY_PACKET_REPEAT=1 COUNT=2 sh docs/test-packet-core.sh ../continuity
```

This separate test uses local sockets with a simulated tunnel. The first
TCP connection must deliver its original random bytes and open the echo
target exactly once. A successful summary must include one overlapping
read, one early frame timeout and two retries across both transports.
The stalls in this fixture are roughly 128 KiB apart, below the 224 KiB
threshold for a second overlap. The remaining TCP and UDP checks run on
the same managed packet core.

## WAN recovery and idle sessions

For the same twelve interruptions with more time for a remote round
trip, use `CONTINUITY_LAB_RECOVERY=repeat-wan` with a gateway running
`-repeat-frames`. The application deadline is 150 s. The 3200 KiB
digest, exact EOF, transport and retry checks are identical to
`repeat`. Use a Go test timeout of at least 180 s.

To test lease renewal, run the following locally.

```sh
CONTINUITY_LAB_RECOVERY=soak sh tools/packet-lab/loopback.sh
```

For a remote test use the same mode with the remote profile and
`go test -timeout=360s`. Both 32-bit sizes set to all ones select a
bounded echo in this fixture. A single TCP stream carries 96 numbered
random 2048-byte records, one outstanding at a time, with at least
one second between starts and a 100 s application pause after reply 48.
The gateway still sends heartbeats. Each exchange has a 15 s deadline.
The test verifies every byte, the final EOF and the core's clean close.
It reports round trips including the first reply after idle, plus
the median, nearest-rank p95 and maximum. The 192 KiB reply stream
stays below the first repeat-fault threshold.
