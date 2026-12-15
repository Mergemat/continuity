# Gateway UDP reply timing, runs 7–21

In [15 trials](gateway-udp.csv), **1,898 of 9,022 gateway socket reads**
returned replies at least one second old. The longest completed submission
to the client transport took **374 ms**. At 10 ms spacing the largest
requested reply buffer returned the most echoes by cutoff. The default
returned the most within one second.

## Method

Each [timed batch](README.md#longer-udp-batches) used a fresh controlled
Linux gateway and a macOS client over IPv6 with HTTP/3 selective retry.
All 15 warmups passed. After a 32-byte warmup echo and a 550 ms pause,
the client sent 720 indexed 960-byte probes. Collection ended four seconds
after the last write. Each trial allowed another 5.2 seconds for gateway
logging before snapshot and shutdown.

Runs 7–12 used the timing instrumentation in `b0a61d5`. Runs 13–21 added
the lab reply buffer option. All preceded `ba9bdbb`. These trials left
production settings unchanged. The [56 nonempty gateway windows](gateway-windows.csv)
reconcile with the run totals and maxima. One unrelated TLS error line
in run 15 was excluded from the structured samples.

## Pacing with the default reply buffer

Each row covers 720 measured probes. Reply counts are cumulative from
each probe's send time. Gateway counters include the warmup. Age measures
elapsed time from the Linux `SO_TIMESTAMPNS` receive timestamp to the
socket read. Submission measures the [relay call](../../internal/relay/udp_session.go)
to send an original reply, including any wait for transport capacity.

| Run | Spacing, ms | ≤500 ms | ≤1 s | ≤2 s | By cutoff | Reads aged ≥1 s / reads | Max age, ms | Max submission, ms |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 7 | 20 | 469 | 703 | 719 | 719 | 0 / 720 | 0 | 0 |
| 8 | 10 | 146 | 213 | 259 | 435 | 157 / 442 | 3,679 | 374 |
| 9 | 40 | 633 | 699 | 702 | 702 | 0 / 717 | 0 | 0 |
| 10 | 40 | 518 | 594 | 658 | 718 | 6 / 721 | 1,169 | 339 |
| 11 | 10 | 256 | 315 | 581 | 695 | 104 / 697 | 2,601 | 274 |
| 12 | 20 | 107 | 181 | 389 | 701 | 168 / 713 | 1,505 | 278 |

All reads had usable timestamps. Zero milliseconds means under 1 ms.
Run 9 recorded the only handover. At 20 ms spacing, runs 7 and 12 were
only 18 echoes apart at cutoff but 522 apart within one second.

## Gateway reply buffer at 10 ms spacing

Each requested size occupied each position once across three blocks.
Counts sum three runs per setting, **2,160 measured probes**. The last two
columns give medians of run maxima in milliseconds. Linux can scale or
cap the requested socket buffer. The default was left untouched.

| Requested buffer | Runs | ≤500 ms | ≤1 s | ≤2 s | By cutoff | Reads aged ≥1 s / reads | Max age, ms | Max submission, ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Default | 13, 18, 20 | 468 | 662 | 838 | 1,525 | 710 / 1,661 | 2,602 | 272 |
| 32 KiB | 14, 16, 21 | 373 | 570 | 862 | 1,343 | 69 / 1,457 | 1,289 | 260 |
| 256 KiB | 15, 17, 19 | 427 | 635 | 882 | 1,737 | 684 / 1,894 | 4,035 | 276 |

Of the 212-echo advantage for 256 KiB over default, 168 came after
two seconds. The 32 KiB runs recorded fewer old replies and fewer reads.
Only replies actually read have age samples. The logs cannot distinguish
unread replies from socket drops. Client ingress drops also varied across
settings. Three runs per setting cannot establish a buffer effect.

## What the gateway saw

Across all 15 runs, the client verified 8,575 of 10,800 replies by cutoff.
At the gateway, 3,633 replies were at least 100 ms old when read, and
365 of 9,020 completed submissions took at least 100 ms. All 22 windows with
replies aged at least one second also recorded a submission of at least
100 ms. In the third windows of runs 8 and 11, the gateway forwarded
no new requests yet read 60 and 78 replies respectively, all at least
one second old. The same reader submits a reply before reading again,
so several shorter waits can accumulate into a longer queue delay.

The [counters](../../GATEWAY.md#gateway-udp-timing-logs) record completed
operations. A blocked submission has no duration sample until it returns.
Run 13 recorded 566 reads and 564 submissions, including the sole submit
error. Submission success does not establish delivery. The windows cannot
pair individual waits with replies. Age also includes kernel processing
and scheduling, and wall-clock adjustments can skew it.
