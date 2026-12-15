# Seeded UDP loss simulation, 15 December 2026

[Thirty simulated runs](retry-loss.csv) compared three modes on five
loss traces at two send schedules. Each run offered 12,000 packets. The
ranges below span ten cases per mode. The same trace reuses its original
losses across modes and schedules. These are deterministic replays.

| Mode | Unique deliveries | Missing | Residual loss | Extra bytes | Restored p50 ms | Restored p95 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Plain | 11,294–11,439 | 561–706 | 4.675–5.883% | 0% | — | — |
| Interleaved XOR | 11,702–11,817 | 183–298 | 1.525–2.483% | 22.04–22.07% | 230–272 | 275–308 |
| Selective retry | 11,869–11,929 | 71–131 | 0.592–1.092% | 4.85–7.31% | 629–689 | 638–727 |

Retry recovered more packets with fewer bytes than parity in every case.
The return request and repeat cost another round trip. At 200 ms each
way, a retry cannot recover a packet by a 500 ms application deadline.
In the steady two-packet trace with jitter and fragmentation, 602 of
11,896 retry deliveries were recovered. That pushed the overall p95 to
651 ms, compared with 235 ms for parity. All runs had zero duplicates.

## What the test measures

[The retry test](../../internal/relay/udp_retry_loss_test.go) uses a
virtual clock and the seeded payloads and original losses from the
[repair test](../../internal/relay/udp_repair_loss_test.go). It sets
one-way delay to 200 ms and drains for 2 s after the last send.
`steady` sends every 5 ms. `bursts60` adds 900 ms after each group of
60 with both peers kept warm.

The traces apply 5% random loss or roughly 5% loss in runs of two or
three adjacent send slots. The two `jitter-fragments` traces add 0–35 ms
jitter, a 1,150-byte frame limit and an independent 1% loss per split
half. Feedback, repeats and tail markers have separate 5% frame loss
draws. Split repeats also face the additional loss.

`first` counts unique verified deliveries. `restored` counts those whose
original transmission lost at least one frame. Percentiles measure time
from original send to first delivery, over all deliveries or just the
restored subset. Zero restored percentiles indicate an empty subset.
`asked` counts requested IDs and `repeats` counts retransmitted packets.
`frames` and `bytes` include both directions and lost frames.
`feedback_bytes` is the reverse subset. Overhead is relative to plain
bytes on the same trace.

The unfragmented plain run submitted 11,656,786 bytes including a
[10-byte header](../../internal/relay/datagram.go) per packet. That
leaves 11,536,786 payload bytes offered, nominally 1.538 Mbit/s steady
or 0.385 Mbit/s over repeated 1.2 s burst cycles. Only unique payload
bytes delivered in time count toward application goodput. Payloads vary
from 64 to 1,350 bytes and the log omits delivered byte totals. The test
does not model link capacity, congestion, QUIC overhead, transport pacing
or application retransmissions. It cannot establish real-path goodput.

## Reproduce and compare

Run from the repository root with Go 1.27.5 and Python 3. This checks
all 30 keys, packet accounting and byte overhead. An empty diff and
zero exit status indicate a match. The saved CSV stays untouched.

```sh
set -o pipefail
python3 - <<'PY' | diff -u tools/packet-lab/retry-loss.csv -
import csv, itertools, re, subprocess, sys

cmd = "UDP_RETRY_LOSS=1 go test -count=1 -v -run '^TestUDPRetryLoss$' ./internal/relay"
log = subprocess.check_output(cmd, shell=True, text=True)
traces = "random burst2 burst3 burst2-jitter-fragments burst3-jitter-fragments"
pending = set(itertools.product(traces.split(), ("steady", "bursts60"),
                                ("plain", "interleaved", "retry")))
tail = "p50_ms p95_ms restored_p50_ms restored_p95_ms asked repeats frames feedback_bytes bytes"
out = csv.writer(sys.stdout, lineterminator="\n")
out.writerow(("trace pace mode first missing loss_pct duplicates restored original_lost "
              + tail + " overhead_pct").split())
plain = {}
for line in log.splitlines():
    if re.match(r"=== RUN\s+TestUDPRetryLoss/", line):
        trace, pace = line.split("/")[1:]
    if " first=" not in line:
        continue
    _, mode, *fields, overhead = line.split()
    pending.remove((trace, pace, mode))
    row = dict(item.split("=") for item in fields)
    restored, lost = map(int, row.pop("restored").split("/"))
    v = {k: int(s) for k, s in row.items()}
    missing = v["missing"]
    assert v["first"] + missing == 12000 and v["duplicates"] == 0
    assert restored + missing == lost
    if mode == "plain":
        plain.setdefault(trace, (lost, v["bytes"]))
        assert restored == 0 and v["bytes"] == plain[trace][1]
    original, base = plain[trace]
    extra = f"{100 * (v['bytes'] - base) / base:.2f}"
    assert original == lost and overhead == f"(+{extra}%)"
    out.writerow([trace, pace, mode, v["first"], missing, f"{100 * missing / 12000:.3f}",
                  v["duplicates"], restored, lost, *(v[k] for k in tail.split()), extra])
assert not pending
PY
```
