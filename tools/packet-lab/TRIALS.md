# Packet lab trials, 15 December 2026

One macOS client reached one temporary Linux gateway over IPv6. The
[lab](README.md) interleaved variants on that route using synthetic
payloads and local targets inside the gateway. No production profiles
were used. Ordered streams delivered more echoes at a higher round-trip
time. Upload results varied by transport and trial period.

## UDP echoes

Each measured run sent 45 probes. Delivery counts unique verified echoes
by the deadline. **Before** counts requests missing at the echo service
when queried. **After** counts successful echo writes with no timely
reply at the client. These counts cannot locate a loss on the route.
The two RTT columns are medians of the per-run p50 and p95 for replies
received by the deadline. Each run has equal weight.

| Trial | Mode | Measured runs | Delivered | Before | After | p50 ms | p95 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Datagrams](datagrams.csv) | Plain | 12 | 484/540 | 14 | 42 | 416.5 | 433 |
| Datagrams | Reply repair | 12 | 498/540 | 4 | 38 | 443.5 | 700.5 |
| [Ordered](ordered.csv) | Plain | 13 | 509/585 | 10 | 66 | 425 | 445 |
| Ordered | Stream | 14 | 616/630 | 0 | 14 | 846.5 | 1194.5 |
| [Carriers](carriers.csv) | Plain | 8 | 322/360 | 5 | 33 | 425 | 438.5 |
| Carriers | Stream, automatic | 4 | 180/180 | 0 | 0 | 1027 | 1342 |
| Carriers | Stream, HTTP/2 | 4 | 180/180 | 0 | 0 | 1259.5 | 1675.5 |
| Carriers | Stream, HTTP/3 | 4 | 180/180 | 0 | 0 | 843.5 | 1066 |

Reply repair recorded 19 recoveries with 58 parity packets and 67,329
repair bytes. Of the 14 extra replies across those runs, 10 correspond
to fewer misses *before* echo, outside the scope of reply repair.

Ordered and carrier trials used a separate warmup echo, then 5 ms probe
spacing and a 3.35 s observation window. One of 14 plain attempts in
the ordered trial timed out during warmup (run 15). It sent no measured
probes. All 14 stream and 20 carrier warmups succeeded. The datagram
file has no warmup field.

All 14 missing stream echoes were in ordered run 1. Only ordered runs
17–28 and the 20 carrier runs extended observation to 10 s. None of
their 59 missing echoes arrived in that extension. Automatic stream
selection chose HTTP/3 in all four carrier runs.

## Uploads

For each serial run, add the durations of two consecutive 256 KiB
uploads. For each parallel batch, take the longest of three concurrent
128 KiB uploads. Tables show the median of these per-run times in ms
and the **total** retries across the reported runs. Compare variants
within a row. The reference was `4b543e6`, pooled was the first shared
limiter at `1fdb2ad`, and early-ack was `0c7f1fb` with ready upload
receipts drained before reads. These trials predate later refinements.

### Automatic transport

[Packet-stack uploads](uploads.csv) timed each transfer from application
TCP dial through receipt verification. The `small` series used a discarded
8 KiB unshared variant in rows labeled `pooled`. The other two series
used the shared limiter.

| Series | Runs per client | Reference ms | Variant ms | Reference retries | Variant retries | HTTP/2 flows, reference | HTTP/2 flows, variant |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Small, serial | 6 | 5553.5 | 8304 | 0 | 0 | 12/12 | 12/12 |
| Adaptive, serial | 8 | 8539 | 10051.5 | 0 | 0 | 9/16 | 11/16 |
| Parallel | 4 | 6296.5 | 4194.5 | 27 | 0 | 3/12 | 12/12 |

All remaining flows used HTTP/3. The parallel transport mix differed
sharply, so these runs cannot isolate the limiter's effect.

### Fixed transport

Each run bypassed the packet stack and used a fresh pool with both paths
and all retries confined to the selected transport. All 64 zero-byte
warmups succeeded with zero retries and are excluded from measured
times. Timing covered opening through session deletion, including
half-close and transfer of the 96-byte receipt on success. Each client
verified the receipt after timing stopped.

| Variant | Workload | Path | Reference ms | Variant ms | Reference retries | Variant retries | Variant passed |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| [Pooled](fixed-uploads.csv) | Serial | HTTP/2 | 9924.5 | 13496 | 1 | 1 | 4/4 |
| Pooled | Serial | HTTP/3 | 8360 | 9426 | 0 | 0 | 4/4 |
| Pooled | Parallel | HTTP/2 | 4324.5 | 8997.5 | 2 | 4 | 4/4 |
| Pooled | Parallel | HTTP/3 | 5311.5 | 5312 | 6 | 0 | 4/4 |
| [Early-ack](early-ack.csv) | Serial | HTTP/2 | 10466.5 | 20013.5 | 1 | 0 | 4/4 |
| Early-ack | Serial | HTTP/3 | 14483 | 11262 | 0 | 0 | 4/4 |
| Early-ack | Parallel | HTTP/2 | 11939.5 | 11000 | 16 | 10 | 3/4 |
| Early-ack | Parallel | HTTP/3 | 7171.5 | 9437 | 12 | 0 | 4/4 |

All 32 reference runs passed. **Early-ack parallel HTTP/2 run 8 failed.**
Its 22,192 ms elapsed time and eight retries are included. The CSV does
not identify the cause. With just four runs per client per row, even
the reference parallel HTTP/2 median shifted from 4324.5 to 11939.5 ms
between trials. Fewer retries did not consistently mean faster uploads.
