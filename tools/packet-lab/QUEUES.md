# UDP receive queues under burst load

In [18 HTTP/3 selective retry trials](queues.csv), the widest receive
buffer recorded the fewest local overflows at both rates. That did not
consistently translate into timely echoes. At 1 ms spacing it returned
**289 of 2,160** probes within two seconds, compared with **591** for
stock. At 5 ms it returned **481** within two seconds, compared with
**510** for stock. By the final cutoff the wide setting was 13 echoes
ahead of stock at 5 ms, with substantial variation across runs.

## What changed

The CSV's `mode` identifies the application-facing gVisor UDP receive
buffer in the [forwarder](../../internal/packet/stack.go). Every run used
`udp-retry` over HTTP/3. Stock left the socket option untouched. Test-only
overlays called `ep.SocketOptions().SetReceiveBufferSize(64<<10, true)`
for short or `ep.SocketOptions().SetReceiveBufferSize(512<<10, true)`
for wide after creating the UDP endpoint. These are requested buffer
sizes. They do not specify how many payloads fit.

The [batch client](../../cmd/continuity-core/route_batch_darwin_test.go)
verified a 32-byte warmup, paused 550 ms, then offered 720 indexed
960-byte requests. All 18 warmups and receipt checks passed. Each setting
ran three times per interval, once in each position in a block of three.
Runs 1–9 offered 7.677–7.678 Mbit/s at 1 ms spacing. Runs 10–18 offered
1.535–1.536 Mbit/s at 5 ms spacing. These rates use the elapsed time
across 719 send intervals and exclude transport overhead.

## Application replies

Each row covers **2,160 measured requests**. The first three counts are
cumulative from each request's send time. Late means a verified reply
after two seconds but before collection ended. The common cutoff was
four seconds after the last write, allowing the earliest probes about
4.72 s or 7.60 s, respectively. Comparisons across rates therefore have
different observation windows.

| Spacing | Buffer | ≤500 ms | ≤1 s | ≤2 s | Late | By cutoff | Run range out of 720 | Before echo | After echo |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 ms | Stock | 107 | 265 | 591 | 162 | 753 | 158–312 | 1,144 | 263 |
| 1 ms | Short | 106 | 404 | 559 | 107 | 666 | 213–236 | 1,341 | 153 |
| 1 ms | Wide | 57 | 153 | 289 | 273 | 562 | 152–241 | 598 | 1,000 |
| 5 ms | Stock | 175 | 340 | 510 | 394 | 904 | 159–503 | 223 | 1,033 |
| 5 ms | Short | 120 | 247 | 398 | 359 | 757 | 199–336 | 459 | 944 |
| 5 ms | Wide | 121 | 279 | 481 | 436 | 917 | 204–418 | 501 | 742 |

Overall, **4,559 of 12,960** replies arrived by the cutoff, including
1,731 late replies. After the drain a [TCP query](../../cmd/continuity-core/route_darwin_test.go)
retrieved the echo service's receipt. Of 8,401 missing replies, 4,266
requests were absent at query time (`before_echo`) and 4,135 had a
successful echo write without a verified reply by cutoff (`after_echo`).
No echo writes failed and no duplicate requests or replies were recorded.
The receipt cannot identify a failing hop or establish permanent loss.

## Local queue and send timing

The [endpoint](../../internal/packet/stack.go) counted **721 arrivals per
run**, including the warmup. Each row below therefore starts with 2,163.
Overflow counts receive-buffer admission failures. Pending is the
[shutdown residual](../../internal/relay/udp_client.go) after subtracting
reads, overflows and closed-receiver drops. All closed counts were zero.
The only pending counts were 85 in run 14 and 197 in run 18. They describe
unread requests at the final sample, separate from late application replies.

| Spacing | Buffer | Read | Overflow | Pending | Max queue wait, ms | Max send time, ms | Sends ≥100 ms | Reply p50 / p95, ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 ms | Stock | 1,019 | 1,144 | 0 | 831 | 186 | 10 | 1,367 / 3,419 |
| 1 ms | Short | 822 | 1,341 | 0 | 419 | 244 | 6 | 904 / 2,567 |
| 1 ms | Wide | 1,602 | 561 | 0 | 3,878 | 203 | 31 | 2,034 / 4,175 |
| 5 ms | Stock | 1,956 | 207 | 0 | 1,626 | 165 | 24 | 1,833 / 5,796 |
| 5 ms | Short | 1,720 | 443 | 0 | 816 | 210 | 18 | 2,112 / 5,271 |
| 5 ms | Wide | 1,803 | 78 | 282 | 6,001 | 209 | 80 | 2,037 / 5,281 |

Counts are sums. Times are **medians of the three run statistics**.
Queue wait measures the time from the endpoint timestamp to a successful
read, so it omits unread packets. Send time measures a single
[relay send call](../../internal/relay/native.go). Reply percentiles
use only verified replies. In the 5 ms wide runs, maximum queue waits
ranged from 1,082 to 6,640 ms. These interleaved runs did not encounter
identical conditions. Three runs per setting cannot establish a causal
effect or justify changing the default.

## Reconciling the counters

* The endpoint counted 12,978 arrivals, 8,922 reads, 3,774 overflows
  and 282 pending. The core recorded 8,921 successful sends. Run 14 had
  636 reads and 635 sends, the only difference. The 17 `local_drops`
  span both directions and must not be added to ingress overflow.
* Removing 18 warmups leaves 8,903 core sends. The service recorded
  8,694 measured requests. The 209 difference is an aggregate across
  observation points and times. The 4,266 before-echo count balances
  as 3,774 overflows plus 282 pending, one read without a successful
  send and that 209 difference. These totals do not match individual
  indices to particular drops.
* The core recorded 5,040 successful writes toward the application,
  including the 18 warmups. That leaves 463 more than the 4,559 verified
  replies. The core can continue working after the cutoff. This difference
  cannot be counted as additional verified late echoes.

Run this offline from the repository root to check each row and the totals.

```sh
python3 - <<'PY'
import csv
from collections import Counter

groups, sums = Counter(), Counter()
with open("tools/packet-lab/queues.csv", newline="") as f:
    for row in csv.DictReader(f):
        assert row["status"] == "ok" and row["carrier"] == "h3"
        groups[row["interval_ms"], row["mode"]] += 1
        r = {k: int(v) for k, v in row.items() if v.isdigit()}
        assert r["ingress_received"] == 721 == sum(r["ingress_" + k]
            for k in ("read", "dropped", "pending", "closed"))
        assert r["within500"] <= r["within1000"] <= r["within2000"] <= r["delivered"]
        assert r["delivered"] + r["before_echo"] + r["after_echo"] == 720
        assert not any(r[k] for k in ("echo_write_failed", "duplicate_requests",
                                      "duplicate_replies", "ingress_closed"))
        sums.update(r)
assert groups == {(i, m): 3 for i in ("1", "5") for m in ("stock", "short", "wide")}
assert [sums[k] for k in ("ingress_read", "ingress_dropped", "ingress_pending",
                           "sent", "received", "before_echo", "after_echo",
                           "delivered")] == [8922, 3774, 282, 8921, 5040, 4266, 4135, 4559]
assert sums["delivered"] - sums["within2000"] == 1731
assert sums["sent"] - 18 - (12960 - sums["before_echo"]) == 209
assert sums["received"] - 18 - sums["delivered"] == 463
print("18 runs reconciled")
PY
```

## Slower pacing with the stock buffer

[Six further trials](pace.csv) used stock gVisor and HTTP/3 selective
retry. Each run sent 720 measured 960-byte requests after the warmup,
with the same four-second cutoff after the last write. Rows follow trial
order. The reply counts exclude the warmup.

| Run | Spacing, ms | Offered Mbit/s | Overflow | ≤500 ms | ≤1 s | ≤2 s | By cutoff | Reply p50 / p95, ms |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 10 | 0.768 | 75 | 42 | 141 | 210 | 356 | 1,407 / 7,091 |
| 2 | 20 | 0.384 | 0 | 203 | 256 | 294 | 607 | 2,387 / 4,081 |
| 3 | 40 | 0.192 | 0 | 675 | 717 | 717 | 717 | 280 / 608 |
| 4 | 40 | 0.192 | 0 | 134 | 188 | 253 | 650 | 2,993 / 5,126 |
| 5 | 20 | 0.384 | 0 | 395 | 694 | 717 | 717 | 449 / 968 |
| 6 | 10 | 0.768 | 28 | 36 | 89 | 140 | 348 | 2,831 / 5,558 |

At **25 packets per second** (40 ms spacing), consecutive runs returned
**717 and 188 of 720** replies within one second. Both read all 721 local
arrivals including the warmup, with zero overflow or pending packets.
In run 4, another 462 verified replies arrived after one second and
before the cutoff. These trials cannot locate the delay. The percentiles
measure application echo times. Neither CSV collected the later
[`maxQUICSmoothedRTTMs` field](../../internal/relay/udp_client.go) for
the pooled QUIC connection.
