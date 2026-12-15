# Selective UDP history under load

A request for a missing packet has to travel back to its sender. At
1,000 packets/s a 256-entry ring overwrites the original after about
256 ms. Even if the request arrives intact, a 400 ms round trip is too
long. A 1,024-entry ring with a separate 1 MiB page budget retained
most eligible originals across the rates in this [simulation](history.csv).

Each row below combines five [seeded loss patterns](LOSS.md) with
12,000 originals each. A fixed mask loses 3,180 of the 60,000 originals
in each cell. Counts are first deliveries of those missing packets.
The simulator checks payloads, duplicate delivery and the delivery of
all intact originals. Only feedback and repeats can restore a lost
original. They are also subject to loss.

| Nominal RTT, ms | Interval, ms | Offered payload, Mbit/s | Restored with 256 | Restored with pages |
| ---: | ---: | ---: | ---: | ---: |
| 400 | 1 | 7.69 | 24 | 2668 |
| 400 | 2 | 3.85 | 2691 | 2703 |
| 400 | 3 | 2.56 | 2713 | 2713 |
| 400 | 5 | 1.54 | 2749 | 2749 |
| 400 | 10 | 0.77 | 2706 | 2706 |
| 700 | 1 | 7.69 | 24 | 2597 |
| 700 | 2 | 3.85 | 21 | 2696 |
| 700 | 3 | 2.56 | 2045 | 2713 |
| 700 | 5 | 1.54 | 2748 | 2748 |
| 700 | 10 | 0.77 | 2707 | 2707 |

Restoration costs bandwidth and time. For example at 700 ms and
1 ms spacing, the two directions together submitted 58,788,874 bytes
with the original window and 61,972,343 with pages. Restored packets
may miss an application's deadline. The [history file](history.csv)
includes a separate p95 for restored packets. It counts a submission
even when the simulator discards the frame. QUIC overhead, congestion
control, pacing and host queues are outside this model. Compare
[actual echo batches](BATCH.md) and [queue pressure](QUEUES.md) before
drawing conclusions about a particular link.

## Reproduce

From the repository root with the pinned Go toolchain, run

```sh
UDP_RETRY_RATE=1 go test -count=1 -v -run '^TestUDPRetryRate$' ./internal/relay
go test -run '^$' -bench '^BenchmarkUDPRetry(Cache)?$' -benchmem -benchtime=300ms ./internal/relay
```

The first command can also be run on the earlier 256-entry implementation
at `68c82e3`. The rate harness uses a simulated clock. Each case prints
the trace, base RTT and interval in its test name and the restored
fraction, request and repeat counts, p95 and byte count in its log.
Only the page version enforces the recovery floor across the sweep.

On one Apple M5 Pro, the warmed cache microbenchmark at 1,000
packets/s simulated time reported zero allocations per operation for
64, 512, 960, 1,350 and 2,070 byte inputs, including periodic pruning.
After the initial 1,024 inserts, it held 1,024, 1,024, 1,024, 760 and
443 replayable packets respectively. The maximum observed retained
size was about 1,074 KiB per sender, including metadata. The page
budget covers packet bytes only. The benchmark excludes channels,
allocator overhead and transport state. The attachment releases its
storage after idle cleanup or close.
