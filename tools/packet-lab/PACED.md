# Paced UDP delivery over IPv6, 15 December 2026

With 100 synthetic requests per second on this route, ordered HTTP/2
returned the most replies within one second and by the cutoff. Selective
retry returned more within 500 ms. HTTP/2 had one run with a 5.7 s
client queue delay. No setting consistently met a one-second deadline.

## Method

The [nine trials](paced-carriers.csv) used the [timed batch](README.md#longer-udp-batches)
at revision `e3aeae3`. Each ran a fresh macOS packet core and a private
Linux echo gateway. After a verified 32-byte warmup and a 550 ms pause,
the client sent 720 indexed 960-byte probes at 10 ms intervals, a nominal
768 kbit/s of application data in each direction for full delivery.
The cutoff was four seconds after the last write. The client checked
each reply and requested independent echo receipts. All nine warmups
and batch checks passed with no duplicate requests, duplicate replies
or reported echo write errors.

Each requested mode occupied each of three positions once. **Run 24
failed the carrier check.** The lab had limited the initial readiness
check to HTTP/3. An ordered flow could still resume over HTTP/2 without
repeating that check. The run reported one resume and HTTP/2 use. Its
batch counts are retained separately. The lab now enforces its selection
on opening and resume requests too. Normal gateway behavior is unchanged.

## Replies verified by the client

Counts are cumulative. Each deadline is relative to an individual
probe's send time. Percentages use all offered probes in that row.
The mixed run is outside both single-carrier groups.

| Observed mode | Runs | Offered | ≤500 ms | ≤1 s | ≤2 s | By cutoff |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Ordered HTTP/2 | 23, 25, 30 | 2,160 | 419 | 1,146 (53.1%) | 1,663 | 1,939 (89.8%) |
| Selective retry on HTTP/3 | 22, 27, 29 | 2,160 | 596 | 776 (35.9%) | 1,004 | 1,708 (79.1%) |
| Ordered HTTP/3 | 26, 28 | 1,440 | 165 | 501 (34.8%) | 754 | 1,134 (78.8%) |
| Requested HTTP/3, HTTP/2 observed | 24 | 720 | 29 | 123 (17.1%) | 224 | 433 (60.1%) |

Grouping by requested mode instead gives 624 within one second and
1,567 by the cutoff out of 2,160 for the three HTTP/3 ordered attempts.
The sample is small. Delay changed over time, the forced transports
lost their position balance, and observations within a burst are related.

## Where the delay appeared

The [gateway windows](paced-windows.csv) include warmups and measure
completed operations. In the three HTTP/2 runs, none of 1,996 gateway
reads were aged 100 ms or more. In the selective runs 992 of 1,818 were,
as were 825 of 1,143 in the two HTTP/3-only ordered runs. These counters
predate the socket drop measurement. A blank QUIC RTT field means no
sample was available.

HTTP/2 delivered all 720 replies in runs 23 and 25. Their one-second
counts differed, at 257 and 666. In run 30 the client dropped 20 local
ingress packets and recorded up to 5,723 ms of queue wait. Its relative
request delay p95 was 5,242 ms and its reply delay p95 was 624 ms among
matched replies. The [direction method](DIRECTION.md) measures delay
above the fastest sample, with each direction normalized separately.

These results support retaining both carriers. They cannot establish a
universal preference, a provider policy or performance for another route.
