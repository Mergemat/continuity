# Packet route trials, 2026-12-15

One macOS arm64 machine on one uplink, one temporary Linux amd64
gateway, two address families, one unprivileged test port. The isolated
application used the real managed packet core and synthetic echo targets.
No public web service, real tunnel device or device-wide route change
participated. The trial covered about twelve minutes. Results include
the application's stack and the gateway. They cannot isolate the ISP,
predict long-term availability or measure traffic classification.

There were 49 process launches. Five IPv4-only launches received no
authenticated grant within the five-second check, across multiple builds.
The remaining 44 reached the gateway with IPv6 available. One of those
had a bulk download timeout. The failure of one address family here
does not identify the cause.

## Startup

Each series had eight pairs of fresh processes, alternating build order
by round. Four pairs used IPv6 alone and four used IPv4 first with IPv6
as alternate. The latter used IPv6 for UDP. Each launch sent 45 datagrams
and verified an 8192-byte TCP response. See the [method](README.md).
The baseline was built from `2c498b8`. The first change reused the
HTTP/3 transport used for permission checks. The second also supported
resumable single-address sessions. The Darwin queue change came later.

| Series | Build | Ready ms | UDP setup ms | First echo after ready ms | Ready + first echo ms | Median RTT ms | p95 RTT ms | Replies |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 1 | Baseline | 705 | 713 | 1094 | 1844.5 | 384 | 943 | 354/360 |
| 1 | Reuse | 742.5 | 359.5 | 768 | 1483.5 | 372.5 | 542.5 | 347/360 |
| 2 | Baseline | 764 | 698.5 | 1030.5 | 1803 | 336.5 | 877.5 | 353/360 |
| 2 | Reuse and recovery | 779.5 | 370.5 | 748.5 | 1534 | 364 | 585 | 349/360 |

Each time is the median of eight run-level values. Ready covers process
startup and gateway admission. First echo starts at the UDP test, after
readiness. The sum excludes application fixture initialization. RTT
includes startup buffering and uses received packets only. The first
series counted the first setup attempt even in one run where it failed
and the next flow succeeded. Missing replies increased in both series.
The clearest improvement was startup. The measurements do not show
better delivery or consistently lower steady-state latency.

## Bulk transfers

Times are in seconds through receipt of the digest. Each row used a new
process, a small probe, a 2 MiB download, then a 512 KiB upload. These
are sequential observations during changing network conditions. They
include connection setup and cannot establish a throughput ranking.

| Build | Primary / alternate | Download | Upload |
|---|---|---:|---:|
| Baseline | IPv4 / IPv6 | 9.855 | 7.301 |
| Baseline | IPv6 / IPv4 | 2.710 | 3.247 |
| Baseline | IPv6 only | 2.619 | 2.715 |
| Baseline | IPv6 / IPv4 | 2.330 | 3.058 |
| Reuse | IPv6 / IPv4 | 2.338 | 6.509 |
| Baseline | IPv6 / IPv4 | 2.912 | 6.351 |
| Reuse and recovery | IPv6 / IPv4 | Timeout at 20 s after 1,376,256 bytes | 3.205 |
| With queue fix | IPv6 / IPv4 | 6.582 | 4.082 |
| With queue fix, 1800 kbit/s threshold | IPv6 / IPv4 | 9.669 | 4.214 |
| With queue fix, 1800 kbit/s threshold | IPv6 / IPv4 | 8.376 | 3.328 |
| With queue fix | IPv6 / IPv4 | 5.706 | 5.120 |
| With queue fix and final close check | IPv6 / IPv4 | 3.649 | 6.603 |

One of two threshold runs recorded a slow-path switch. This small
sample did not justify enabling a threshold by default. The timeout
occurred on HTTP/3 with no recorded stall or retry. Its cause remains
unresolved.

Early trials stopped the core after checking application data. The last
TCP summary could record failure during shutdown even after a successful
digest check. Only the final row waited for all three successful TCP
summaries before exit. In that run the first UDP echo took 736 ms, all
45 echoes arrived, download goodput was 4.598 Mbit/s and upload goodput
was 0.635 Mbit/s. The lab was stopped and its temporary files removed.

## Follow-up on incomplete frames, local only

The earlier failed VPS download had no per-frame timing. The following
experiment establishes one way a transfer could hit an application
deadline while reporting zero stalls. It cannot identify the cause of
that particular failure.

* With a simulated clock and one byte arriving every second, the
  baseline completed in 36 s for a partial payload and 39 s for a
  partial header. Neither triggered recovery. With a negotiated reserve,
  both completed in 4 s after the change, resuming from byte 32768.
  Without a compatible reserve the original transfer continued.
* On loopback, 20 repetitions per direction passed between authenticated
  HTTP/3 and HTTP/2 with a forced partial frame and a 350 ms test limit.
  Two further runs used a 4 s limit, 12 s regular timeout and 250 ms
  between fragments. They resumed at 262144 bytes and finished in
  4.015 s toward HTTP/2 and 4.018 s toward HTTP/3. Each recorded one
  frame timeout, one retry and an exact match in both directions.
* The delayed TCP fixture used the baseline, changed build, changed
  build and baseline in that order. Each launch used two rounds with
  `--queue --size 2097152 --fragment 16384 --rtt 260 --gap-ms 0`.
  Median download time was 789.53 ms before and 788.83 ms after.
  Median upload time was 1578.78 ms before and 1579.28 ms after.
  No stalls or retries occurred on the unimpaired transfers. Four
  samples per direction per build cannot establish a speed improvement.

See [frame recovery](../../EXCHANGE.md#detecting-incomplete-frames)
for the test command and [diagnostics](../../GATEWAY.md#diagnostics)
for the additional opt-in fields.

## Controlled incomplete frames on the VPS

This separate trial used one disposable gateway, an isolated app stack
and a new managed process for each launch. The gateway recorded only
the initial HTTP version of each injected fault. One client ran at a
time, so the ordered records can be compared to the final client path.
The baseline was `51741d5` and the recovery build was `0e5a0e0`. Both
downloaded 512 KiB of synthetic data, with a 20 s deadline and a
[nine-second delay](README.md#incomplete-frame-recovery) on a single
incomplete frame. Each passing transfer verified the challenge, SHA-256,
exact length, EOF and successful TCP summary.

The address column lists primary and optional alternate families in
order. All completed transfers used IPv6. A separate IPv4-only launch
failed admission after five seconds, before any download. No IPv4 path
authenticated during the dual-address tests. A separate probe below the
fault threshold recorded 41/45 UDP echoes, a 410 ms median echo RTT,
a 658 ms p95 and an 8192-byte TCP download in 882 ms.

Times exclude gateway admission. Total runs from the application dial
through digest receipt. The last four trials also measured the longest
blocking payload read. This is a different clock from the protocol's
frame timer. Earlier buffered data can overlap the injection.

| Run | IP | Core | Injected on | Final | Total ms | Longest read ms |
|---:|---|---|---|---|---:|---:|
| 1 | 6 | Baseline | h3 | h3 | Timeout | — |
| 2 | 6 | Recovery | h2 | h3 | 7347 | — |
| 3 | 6 | Recovery | h2 | h3 | 8507 | — |
| 4 | 6 | Baseline | h3 | h3 | 15299 | — |
| 5 | 6 | Baseline | h2 | h2 | 11625 | — |
| 6 | 6 | Recovery | h2 | h3 | 8029 | — |
| 7 | 6 | Recovery | h3 | h2 | 15551 | — |
| 8 | 6 | Baseline | h2 | h2 | 10979 | — |
| 9 | 4/6 | Recovery | h3 | h2 | 10664 | — |
| 10 | 6/4 | Recovery | h3 | h2 | 12970 | — |
| 11 | 6/4 | Baseline | h2 | h2 | 11039 | — |
| 12 | 4/6 | Baseline | h3 | h3 | 11326 | — |
| 13 | 4/6 | Baseline | h3 | h3 | 12972 | — |
| 14 | 4/6 | Recovery | h2 | h3 | 15014 | — |
| 15 | 6/4 | Baseline | h2 | h2 | 11223 | — |
| 16 | 6/4 | Recovery | h2 | h3 | 13838 | — |
| 17 | 6 | Recovery | h2 | h3 | 7541 | 4415 |
| 18 | 6 | Baseline | h2 | h2 | 9997 | 7207 |
| 19 | 6 | Baseline | h3 | h3 | 11990 | 9070 |
| 20 | 6 | Recovery | h3 | h2 | 9577 | 5284 |

The baseline completed 9/10, with one timeout after 360448 bytes.
Recovery completed 10/10, with one frame timeout and one retry in each
run. Six moved from HTTP/2 to HTTP/3 and four in the reverse direction.
Successful transfers had median times of 11.326 s for the baseline
and 10.121 s for recovery. The timeout is excluded from both timing
comparisons. The slowest recovery took 15.551 s. Initial transports
varied, the sample is small and some recovery runs took longer than
the nearest baseline run. This trial tests continuity during a specific
fault. It cannot establish a general speed advantage or explain the
earlier uninstrumented outage.

In runs 17–20 the longest read started at 262144 application bytes.
The two recovery pauses were 4.415 and 5.284 s. Each corresponding
maximum protocol frame wait was 4.001 s. The two measures overlap but
have different start points, so their difference is not a direct
measurement of handshake latency. With the same fixture on loopback
the longest read was 9.026 s on the baseline and 3.998 s with recovery.
The temporary gateway and its files were removed after the trial.

## Overlapping recovery on the VPS

Six pairs used the same controlled partial frame, fresh processes and
the same 512 KiB integrity check. Order alternated within each profile.
The baseline was the signed core from before overlapping reads
(`5a1f1dc` source tree). Both builds already had the four-second
watchdog. The changed build could also start one overlapping GET on
the other transport after two seconds. The server recorded 12 injected
faults. The table follows launch order. All final paths used IPv6.
The `dual4` and `dual6` profiles list IPv4 and IPv6 first respectively.

Pause measures the longest application payload read. Total ends at
digest receipt. Wait and read are the two parts of a winning overlap
from the first fragment to launch and from launch through the first
complete replacement frame. They can differ slightly from the pause
because of application buffering. All times are in milliseconds.

| Pair | Profile | Core | Initial | Final | Pause | Total | Wait | Read |
|---:|---|---|---|---|---:|---:|---:|---:|
| 1 | v6 | baseline | h3 | h2 | 5391 | 9590 | — | — |
| 1 | v6 | changed | h2 | h3 | 2512 | 7402 | 2000 | 516 |
| 2 | v6 | changed | h3 | h2 | 3342 | 11585 | 2001 | 1342 |
| 2 | v6 | baseline | h2 | h3 | 5596 | 17579 | — | — |
| 3 | dual4 | baseline | h2 | h3 | 4866 | 12157 | — | — |
| 3 | dual4 | changed | h2 | h3 | 2923 | 11458 | 2000 | 925 |
| 4 | dual4 | changed | h2 | h3 | 2870 | 12513 | 2001 | 871 |
| 4 | dual4 | baseline | h2 | h3 | 4947 | 11675 | — | — |
| 5 | dual6 | baseline | h3 | h2 | 4925 | 8046 | — | — |
| 5 | dual6 | changed | h3 | h2 | 2843 | 9070 | 2000 | 845 |
| 6 | dual6 | changed | h2 | h3 | 2910 | 8570 | 2000 | 921 |
| 6 | dual6 | baseline | h3 | h2 | 5795 | 9758 | — | — |

All twelve transfers passed. In each baseline run the watchdog expired
and the core retried once. All six overlaps won before that deadline.
The median pause fell from 5169 to 2890 ms. The longest read began
after 262080 or 262144 payload bytes. The pause was shorter in all six
pairs, including the three with the same initial transport. Median total
time was 10716.5 ms before and 10264 ms after. Total time increased in
pairs 4 and 5. These observations cover an injected stall on one route.
They provide no estimate of the frequency of such stalls in ordinary use.

A separate probe below the injection threshold returned 45/45 UDP
echoes and 8192 bytes over TCP without a hedge or retry. A full local
run without injection also reported zero overlaps for its probe, 2 MiB
download and 512 KiB upload. The VPS fixture was removed after testing.

For local reproduction, `TestLivePartialFrame` exercises a 350 ms
deadline in both directions. In 12 runs per case with the race detector,
median completion from HTTP/3 moved from 382 to 208 ms and from HTTP/2
from 402 to 230 ms. All resumed at byte 262144 and preserved both payloads.

## Repeated recovery on macOS loopback

The previous VPS trial used one fault per session. The following
[local tests](README.md#repeated-stalls-in-one-stream) use several
faults at distinct cursors in a single TCP flow. The managed packet
core and synthetic application used an isolated socket pair.

| Build | 3200 KiB download | Longest read | Overlap wins | Early frame timeouts |
|---|---|---:|---:|---:|
| `21e9d8f` | 70 s timeout after 2560 KiB | 9029 ms | 1 | 1 |
| Restore early detection after delivery | Verified in 46.134 s | 4002 ms | 1 | 11 |
| Also bound incomplete replay frames | Verified in 46.186 s | 4000 ms | 1 | 11 |

The first two processes ran concurrently on separate loopback ports.
The final build ran separately. Twelve faults at the configured deadlines
account for 46 s by design. This does not measure normal goodput. With
the earlier build a retry could keep the longer silence timeout through
subsequent frames, even after advancing the cursor.

With a simulated clock and twelve consecutive silent interruptions the
earlier build took 136 s and the changed build took 48 s. With trickling
frames the earlier build exceeded 160 s. The changed build took 48 s
without overlap and 46 s with one overlap. A separate test with both
paths stuck at the same cursor exhausted its two attempts in 16 s.
A replacement taking 10 s after the initial 4 s stall still succeeded.

The Celare driver passed two runs each of the regular, extended-port and
address-failover cases with the extra interruptions enabled. The test
checked a single target dial and byte-exact 1048811-byte TCP echo on
the interrupted connection. These tests do not exercise mobile hardware
or measure sustained reliability on a public route.

## Repeated interruptions on a remote route

The macOS core at `377e8da` ran the 3200 KiB challenge against a
disposable gateway over IPv6. The gateway recorded twelve delayed frames
alternating between HTTP/3 and HTTP/2, six on each transport. The first
overlapping read won. Eleven subsequent timeouts triggered eleven retries
at the committed byte offset. The application verified all 3276800 bytes,
the challenge digest, EOF and clean session close in the 150 s test.

| Run | Application time | Longest application read |
|---|---:|---:|
| Remote, original lease policy | 112.039 s | 7585 ms |
| Mac loopback, activity-based renewal | 46.150 s | 4002 ms |

The remote core's maximum measured frame read was 4001 ms. A read in the
application can also include the wait for a replacement request and new
data. No local write exceeded 2 ms in the remote run. The two environments
have different round trips and throughput. Their elapsed times cannot
measure the effect of the renewal change.

## Active traffic and 100 seconds idle

The original gateway asked for a fresh download request approximately
every 30 seconds. Under a simulated clock it sent the first renewal at
32 seconds even with an upload every 20 seconds. With four such uploads
the changed gateway kept the same response open until 110 seconds, 30
seconds after the last upload. A session with no traffic still renewed
within 32 seconds. Duplicate parts, duplicate acknowledgements and
rejected requests did not postpone renewal.

Two sequential runs on the same remote gateway host used the same
macOS client binary and one TCP session per run. Both finished on
HTTP/2 over IPv6. Each verified 96 random numbered echoes, including
48 after a 100 s application pause, followed by EOF and a clean close.
Both recorded 49 heartbeats, zero frame stalls and zero retries.
Each echo stream stayed below the first fault threshold of 256 KiB.

| Gateway policy | Requests | Median | p95 | Maximum | First after pause | Replies over 1 s |
|---|---:|---:|---:|---:|---:|---:|
| Fixed renewal | 109 | 541.5 ms | 1739 ms | 1877 ms | 576 ms | 9 |
| Activity-based renewal | 106 | 405.5 ms | 589 ms | 788 ms | 424 ms | 0 |

The second run used three fewer requests. Latencies varied even before
the first possible renewal. The fixed-policy run already had three
replies over one second among its first 19 records. These observations
cannot isolate the effect on latency or predict long-term reliability.

## Reusing a successful recovery path

The [repeat fixture](README.md#repeated-stalls-in-one-stream) interrupted
the same 3200 KiB response size twelve times per run. Each trial had a
fresh client session. The terminal session summary, byte count, SHA-256
digests and EOF all passed in every row. Timed retries are distinct
from overlapping reads.

| Mac loopback | Application time | Longest read | Overlap wins | Timed retries | Requests |
|---|---:|---:|---:|---:|---:|
| `6f83a12`, one overlap | 46.138 s | 4000 ms | 1 | 11 | 30 |
| Rearm after progress | 24.139 s | 2002 ms | 12 | 0 | 30 |
| Earlier trickle recovery and path comparison | 13.157 s | 1996 ms | 12 | 0 | 30 |

In a separate loopback test without fault injection, all 45 UDP echoes,
an 8 KiB probe, a 2 MiB download and a 512 KiB upload verified. The
Celare driver also passed two repetitions of all three packet cases
with an initial cut and two subsequent interrupted headers.

### Remote IPv6 results in run order

One disposable gateway recorded 60 interruptions across five sequential
runs. The client used the same profile throughout. The original binary
used its original test harness. The changed versions required all twelve
overlaps to win with zero serial retries. Both intermediate builds failed
that performance check after losing their fifth overlap.

| Client | Application time | Longest read | Overlap wins / attempts | Timed retries | Requests |
|---|---:|---:|---:|---:|---:|
| Rearm after progress | 121.412 s | 7613 ms | 4 / 5 | 8 | 33 |
| `6f83a12` | 82.050 s | 6566 ms | 1 / 1 | 11 | 32 |
| Earlier trickle recovery | 134.349 s | 8399 ms | 4 / 5 | 8 | 33 |
| Compare recent winning paths | 47.401 s | 3535 ms | 12 / 12 | 0 | 32 |
| Same binary, second run | 31.399 s | 2423 ms | 12 / 12 | 0 | 32 |

In the third run the longest successful recovery read on HTTP/3 took
4401 ms versus 856 ms on HTTP/2. In the fourth run eight recoveries
used a new request on the current transport. In the fifth run neither
transport took more than 893 ms to return the first complete recovery
frame and all twelve recoveries changed transport. Both final runs
passed with different path choices. The network varied between runs.
These timings include artificial stalls and cannot establish normal
throughput, performance on other networks or a fixed speedup. Request
counts do not measure duplicate bytes in transport buffers.

A separate simulated-clock test gives each replacement a one-second
delay. Twelve interruptions then take 58 seconds on the original
client and 25 seconds on the changed client, with 13 download GETs
in both cases. If the faster transport stops responding entirely,
the original four-second deadline still leads to a serial retry on the
other transport. The test checks the exact cursor and contents and
waits for cancellation of all outstanding reads.

## Ordinary downloads and rate history

A separate trial on the same day used a disposable IPv6 gateway,
synthetic data and no injected faults. Each cell is a verified 640 KiB
download in seconds, measured from opening through EOF. Each row
used the same pool across all six sessions and separate history per
mode. The [comparison](README.md#compare-download-transports)
uses the Exchange client directly. These times exclude session teardown
and the packet stack. All 18 sessions also closed successfully.

| Client | H2 | H3 | Auto | H3 | H2 | Auto |
|---|---:|---:|---:|---:|---:|---:|
| `e77632b` | 7.898 | 4.203 | 4.361 | 8.300 | 5.245 | 10.390 |
| Rate history only | 6.229 | 36.683 | 2.405 | 37.746 | 3.521 | 2.646 |
| Rate history and early overlap | 8.265 | 23.803 | 2.443 | 43.711 | 1.693 | 2.713 |

Both automatic sessions used H3 in the first row and H2 in each later
row. Neither automatic session in the last row needed a rate hint or
overlap. The 43.711 s H3 session completed without a single stall
timeout. Its challenge response had arrived in 1.489 s. Setup time
alone was a poor predictor of transfer time. The large variation, warm
connections and small sample preclude attributing the difference between
rows to the policy.

Three additional trials forced only the first opening handshake.
Every session passed the content and shutdown checks.

| First opening | First transfer | Free choice | Free choice |
|---|---:|---:|---:|
| H3, initial overlap implementation | H3 to H2 in 15.207 s | H2 3.362 s | H2 3.923 s |
| H3, retained samples on both paths | H3 6.856 s | H2 to H3 in 5.957 s | H3 12.811 s |
| H2, retained samples on both paths | H2 3.501 s | H2 1.156 s | H2 1.420 s |

In the first row one early reserve read won without a timeout. In
the second row a rate hint gave H2 a head start on the next opening,
then one stall required a retry on H3. The policy can pick a path
that later slows down. It does not guarantee the faster transport.

A separate simulated-clock test delivers 17 frames of 32 KiB. At
900 ms per primary frame a reserve delivering each frame in 100 ms
finishes the transfer in 7.8 s. At 800 ms per reserve frame the
primary wins and finishes in 15.3 s. At 200 ms per primary frame
there is no extra GET. The test checks exact content and cursor.

### Packet core on the same route

Ten fresh Darwin packet core launches each sent 45 UDP echoes and
verified an 8192-byte TCP response. All TCP sessions completed. The
core reported 450 sends, 414 replies and zero local drops. The missing
36 replies cannot be localized from the client counters.

| Order | Core | Echo replies per launch |
|---|---|---|
| 1–2 | Automatic comparison | 38, 37 |
| 3–4 | `e77632b` | 40, 45 |
| 5–8 | Automatic, baseline, baseline, automatic | 43, 42, 41, 41 |
| 9–10 | Automatic with unavailable peer check | 42, 45 |

The two alternating pairs produced 84/90 and 83/90 replies for the
changed and baseline builds respectively. The longest sequence of
missing packets in those pairs was two. The rate comparison applies
to streaming TCP downloads only. UDP delivery remains best effort.

## UDP direction and optional repair

A further 42 launches of the macOS arm64 core sent 1,890 synthetic
packets on one IPv6 route to a temporary Linux amd64 gateway. Each
launch verified a private TCP receipt. There were no local drop
reports, duplicate requests at the echo service or echo write errors.
An omission after a successful echo write can include gateway work,
network loss, buffering or a missed deadline. See the
[receipt method](README.md#udp-direction-and-repair-trials).

The first four runs on `efdcbde` delivered 165/180. Six more with
fragment counters and buffer reuse delivered 253/270. Across those
ten runs six requests were absent at the service and 26 echoes were
absent at the client after a successful local echo write. The latter
included eight small replies. Fragmentation alone cannot explain all
of the missing replies.

The next comparison alternated repair on, off, off, on. Each run sent
45 probes with fresh process and association state. Every enabled run
negotiated repair. The first series had three blocks of four runs, the
second four. A recovered reply may also have arrived later intact.

| Interval | Repair | Delivered | Missing before echo | Missing after echo | Reconstructed | Parity frames received |
|---|---|---:|---:|---:|---:|---:|
| 75 ms | Off | 254/270 | 1 | 15 | 0 | 0 |
| 75 ms | On | 255/270 | 4 | 11 | 5 | 39 |
| 25 ms | Off | 326/360 | 4 | 30 | 0 | 0 |
| 25 ms | On | 322/360 | 13 | 25 | 13 | 46 |

The enabled runs had fewer missing replies after the echo write and
more missing requests before it. The total received was 577/630 with
repair and 580/630 without. Differences between runs and a single
uplink limit the inference. Leave repair off by default.

A new client requesting repair from the earlier gateway fell back to
plain UDP and delivered 38/45. The older core reached the new gateway
with 44/45. After tightening malformed-frame validation, two further
enabled runs delivered 84/90, including six reconstructed replies.
These four checks are separate from the comparison.

### Local cost

On one Apple M5 Pro, three 300 ms benchmark samples on warmed in-memory
paths gave medians of 76 ns per packet for plain framing and 223 ns
for repair. The mixed group of six responses used 5,224 bytes plain
and 6,621 with parity, an increase of 26.74% before fragmentation,
HTTP/3 and QUIC. Neither path allocated per operation after warmup.
Separately, splitting and joining a 1,350-byte payload initially
allocated 1,160 and 1,792 bytes per operation respectively. With buffer
reuse both measured zero bytes per operation after warmup. These
benchmarks exclude transport allocations, sockets and network time.

```sh
go test -run '^$' -bench '^BenchmarkUDP(Repair|Split)$' -benchtime=300ms -count=3 ./internal/relay
```
