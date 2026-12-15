# Short UDP bursts and upload recovery, 15 December 2026

On this IPv6 route, **490 of 11,520 UDP probes returned within 500 ms**
and **3,944 returned by the cutoff**. Reply repair returned the most
echoes overall. Selective retry returned the most within 500 ms. In a
separate fixed-path upload trial, all transfers succeeded and the largest
change was a 3,086.5 ms decrease in the median HTTP/2 pair time.

## UDP at a nominal 7.68 Mbit/s

Each of the [16 runs](batch.csv) started one [managed packet core](../../cmd/continuity-core/route_darwin_test.go)
and used a synthetic echo target inside the gateway. All 16 warmups
passed, four per mode. The [batch client](../../cmd/continuity-core/route_batch_darwin_test.go)
required an exact 32-byte echo within five seconds, waited 550 ms, then
offered 720 tagged 960-byte payloads at 1 ms intervals. It checked every
reply byte for byte and timed the first match for each index.

The measured offer rate uses 719 payload intervals divided by the time
between the first and last send timestamps. Fifteen bursts took
719.171–719.235 ms at 7.677–7.678 Mbit/s. Plain run 5 took 746.469 ms
at 7.397 Mbit/s. These are short application bursts. The wire rate and
sustainable throughput are unknown. All 16 runs used HTTP/3, including
all four automatic ordered runs. Across four blocks of four runs, each
mode occupied each position once.

**Each mode offered 2,880 measured probes.** The first three columns
count cumulative replies within each probe's own RTT limit. Late replies
took over two seconds but arrived by the shared cutoff, four seconds
after the final write. Earlier probes therefore had up to about 4.75 s.

| Mode | ≤500 ms | ≤1,000 ms | ≤2,000 ms | Late | By cutoff | Missing |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Plain | 122 | 316 | 659 | 236 | 895 (31.1%) | 1,985 |
| Reply repair | 141 | 363 | 778 | 331 | 1,109 (38.5%) | 1,771 |
| Selective retry | 151 | 316 | 667 | 406 | 1,073 (37.3%) | 1,807 |
| Ordered, automatic | 76 | 302 | 702 | 165 | 867 (30.1%) | 2,013 |
| All 11,520 | 490 | 1,297 | 2,806 | 1,138 | 3,944 (34.2%) | 7,576 |

After the UDP drain, a [separate TCP query](../../cmd/continuity-core/route_darwin_test.go)
retrieved 16 groups of 45 [receipt bits](../../internal/labtrace) per run.
Of the missing replies, **6,290** had no request recorded when queried
(`before_echo`). Another **1,286** had a successful local echo write
without a matching client reply by the cutoff (`after_echo`). No echo
writes failed and neither side recorded duplicates. Work could continue
between the cutoff and the query. These counts cannot distinguish delays
from permanent loss or locate a particular queue or network hop.

| Mode | Before echo | After echo | Replies per run | p50 ms | p95 ms | Run p95 range, ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Plain | 1,558 | 427 | 144–297 | 1,431.5 | 3,279 | 2,173–4,097 |
| Reply repair | 1,575 | 196 | 233–314 | 1,438 | 3,233 | 2,028–3,997 |
| Selective retry | 1,673 | 134 | 205–295 | 1,625.5 | 3,411.5 | 2,796–4,149 |
| Ordered, automatic | 1,484 | 529 | 155–253 | 1,372 | 2,626 | 1,568–4,394 |

RTTs include verified replies only. The p50 and p95 columns give the
median of four run-level nearest-rank percentiles, weighting runs equally.
The ordered mode had the lowest median p95 and the fewest replies. Its
p95 ranged from the lowest to the highest in the trial. Four runs per
mode on a changing route offer little basis for choosing a default.
Probes in a burst share the same queues and path.

Whole-association counters include warmups. The cores recorded 5,315
sends, 4,048 receives, four local drops and no stalls or resumes. These
counters cover different observation points and times from the application
counts. The ingress and queue timing fields are blank in this series.
Repair reported 36 recoveries from 176 parity packets. Selective clients
repeated 24 outbound packets, requested 59 replies and accepted 50
repeats. The modes encountered different conditions, so recovery counts
cannot establish how many replies plain delivery would have missed.

## Two consecutive 256 KiB uploads

The [16 upload runs](ramp.csv) used the [fixed-path harness](../../internal/link/upload_lab_test.go)
without the packet stack. Each run opened a fresh pool with both logical
paths pinned to the same transport. Controlled used production changes
through `85a86fb`. Ramp additionally [refreshes the upload estimate](../../EXCHANGE.md#upload-pacing)
after a sufficiently fast receipt at the initial allowance. Both paths
used the order C, R, R, C, R, C, C, R.

All **16 zero-byte warmups** and **32 measured transfers** passed with
zero retries. Warmups took 1,152–3,336 ms and are excluded below. Each
transfer time includes opening, half-close, transfer of the 96-byte
challenge and digest receipt, and session deletion. Receipt verification
follows the timed interval. Single medians use eight
durations per row. Pair statistics use four sums of consecutive durations.
Queue statistics use four run-level peak waits for local upload admission.
These waits are included in elapsed time.

| Path | Client | Single median, ms | Pair median, ms | Pair range, ms | Peak wait median, ms | Peak wait range, ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| HTTP/2 | Controlled | 4,371 | 10,531.5 | 4,259–11,137 | 2,315.5 | 1,110–2,382 |
| HTTP/2 | Ramp | 4,031 | 7,445 | 4,366–9,769 | 1,298.5 | 593–1,750 |
| HTTP/3 | Controlled | 4,347.5 | 8,283.5 | 4,758–10,664 | 1,133.5 | 616–1,418 |
| HTTP/3 | Ramp | 3,866 | 8,036.5 | 4,239–10,632 | 1,005.5 | 842–3,117 |

The HTTP/3 pair median fell by 247 ms, while its longest queue wait more
than doubled. Pair ranges overlap on both transports. Even the controlled
HTTP/2 median shifted from 20,684 ms in the [earlier series](SELECTIVE.md#fixed-path-uploads)
to 10,531.5 ms here. The CSV does not count estimate refreshes. These
short trials cannot isolate the policy's effect or predict parallel uploads.
