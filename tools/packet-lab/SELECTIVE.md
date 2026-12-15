# Selective UDP delivery and fixed-path uploads, 15 December 2026

On this route, selective retry and ordered streams returned every measured
echo by the deadline. Selective retry had a lower median round-trip time
than ordered delivery. Plain datagrams had the shortest median among the
replies that arrived, with 11 missing echoes and one separate warmup timeout.

The [packet lab](README.md) used synthetic traffic to private targets
inside a temporary gateway. These are short trials on a real route.
See [earlier trials](TRIALS.md) for other measurement periods and
[seeded loss simulations](LOSS.md) for comparisons with identical losses.

## Warm UDP bursts

[All 18 attempts](selective.csv) ran in six groups of three, one group
for each ordering of the three modes. Each mode occupied each position
twice. Plain and selective retry used HTTP/3 datagrams. Automatic
ordered delivery used HTTP/3 in five runs and HTTP/2 in run 10. The retry
implementation measured here had a 256-packet history per sender, as in
`958c1a9`.

Each [fast burst](README.md#udp-direction-and-repair-trials) required a
32-byte warmup echo within 5 s. **Plain run 1 timed out at warmup** and
sent no measured probes. After each successful warmup and a 550 ms pause,
the client sent 45 tagged probes at nominal 5 ms intervals, cycling through
32, 1,200 and 1,350 bytes. It counted the first verified reply per index
within 3.35 s of starting the burst. Collection continued until all replies
arrived or 10 s from the same start. No additional replies arrived.

| Mode | Warmups passed | Timely echoes | Before echo | After echo | p50 ms | p95 ms | Run p95 range, ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Plain | 5/6 | 214/225 | 7 | 4 | 313 | 383 | 277–450 |
| Selective retry | 6/6 | 270/270 | 0 | 0 | 423.5 | 916 | 626–1,353 |
| Ordered, automatic | 6/6 | 270/270 | 0 | 0 | 837 | 1,096 | 856–1,653 |

The [client](../../cmd/continuity-core/route_darwin_test.go) measures
round trips from each probe's send time. The table takes the median of
each run's reported p50 or p95, giving each measured run equal weight.
Within a run the client uses the upper middle value for p50 and nearest
rank for p95. Missing replies contribute no time samples.

A separate TCP query retrieved the [echo service receipt](receipt.go).
**Before echo** counts requests absent there when queried. **After echo**
counts successful local echo writes without a timely client reply. The
receipt totals account for every probe with no failed writes. These checks
cannot identify a failing hop or distinguish permanent loss from delays
beyond the observation window.

Across all six retry attachments the client repeated 3 outbound packets,
requested 29 individual replies and accepted 29 repeated replies. It
counted 5,547 extra outbound bytes before QUIC, including headers, control
messages and repeats. These counters include warmups. They exclude the
gateway's outbound overhead. Reordering can trigger feedback, so the 29
accepted repeats do not establish how many echoes would otherwise have
been missing. The modes encountered different network conditions.

## Fixed-path uploads

[All 32 runs](controlled.csv) used the [fixed transport method](TRIALS.md#fixed-transport).
The [upload harness](../../internal/link/upload_lab_test.go) bypassed the
packet stack and used a fresh pool per run. Both logical paths and all
retries stayed on the selected transport. The reference client was
`4b543e6`. The controlled client included production changes through
`85a86fb`. Within each workload and transport the clients ran in the
order R, C, C, R, C, R, R, C, where R is reference and C is controlled.

All zero-byte warmups passed without retries and are excluded from
timings. All 80 measured uploads passed. Timing included opening, half-close,
transfer of the 96-byte challenge and digest receipt, and session
deletion. Each receipt was verified after timing stopped.
Retry columns sum measured request retries across four runs
per client and transport.

### Two consecutive 256 KiB uploads

The single-transfer median uses eight durations. The pair median and
range use four sums of consecutive durations from the same run.

| Path | Client | Single median, ms | Pair median, ms | Pair range, ms | Retries |
| --- | --- | ---: | ---: | ---: | ---: |
| HTTP/2 | Reference | 6,775 | 14,371 | 13,550–17,271 | 4 |
| HTTP/2 | Controlled | 9,536.5 | 20,684 | 9,803–24,881 | 0 |
| HTTP/3 | Reference | 4,968 | 12,951.5 | 3,971–15,894 | 0 |
| HTTP/3 | Controlled | 6,013 | 12,267 | 9,040–17,170 | 0 |

### Three concurrent 128 KiB uploads

Each run started three clients together. The median and range use the
longest individual transfer duration in each of four runs.

| Path | Client | Median of longest durations, ms | Range, ms | Retries |
| --- | --- | ---: | ---: | ---: |
| HTTP/2 | Reference | 9,211 | 3,649–12,106 | 9 |
| HTTP/2 | Controlled | 8,024 | 3,757–13,400 | 0 |
| HTTP/3 | Reference | 5,954.5 | 2,632–8,644 | 6 |
| HTTP/3 | Controlled | 4,991.5 | 3,756–8,260 | 0 |

The reference client retried 19 times in total and the controlled client
recorded no retries. Both parallel medians fell, but the serial HTTP/2
pair median rose by 6,313 ms. On HTTP/3 the median single transfer took
longer even as the median pair finished sooner. The ranges overlap in
every comparison. Four runs per client, changing route conditions and
multiple software changes limit what can be attributed to upload control.
