# Second IPv6 route, 15 December 2026 UTC

On this path the ordered HTTP/2 trials returned every echo by cutoff.
Of those replies, 285 took more than one second. The two HTTP/3 modes
recorded 400 local socket drops between them.
All six separate download checks passed.

## Paced delivery

The [nine runs](second-carriers.csv) repeat the [previous method](PACED.md)
on a second Linux gateway using revision `5b162bc`. Each had a fresh
gateway, a universal macOS packet core bound to Wi-Fi, mutual TLS, a
32-byte warmup and 720 indexed 960-byte requests spaced 10 ms apart.
The targets were synthetic. The active system VPN stayed connected.
Both peers used the requested mode throughout each run. All nine warmups
and receipt checks passed, with zero duplicate requests or replies.

Each row covers 2,160 offered probes. Times are measured per probe.
Collection ended four seconds after the last write.

| Mode | Runs | ≤500 ms | ≤1 s | ≤2 s | By cutoff | Socket drops |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Ordered HTTP/2 | 32, 34, 39 | 1,143 | 1,875 (86.8%) | 2,139 | 2,160 (100%) | 0 |
| Ordered HTTP/3 | 33, 35, 37 | 387 | 1,070 (49.5%) | 1,554 | 1,828 (84.6%) | 170 |
| Selective retry on HTTP/3 | 31, 36, 38 | 933 | 1,062 (49.2%) | 1,248 | 1,772 (82.0%) | 230 |

The [26 gateway windows](second-windows.csv) include warmups. All 5,871
socket reads had timing and drop tracking. No HTTP/2 reads waited 100 ms
in the gateway socket queue. In the ordered HTTP/3 runs 1,406 of 1,885
reads did, as did 521 of 1,823 in the selective runs. Runs 37 and 38
also lost 80 and 52 packets respectively at the local client ingress.

Linux [drop reports](../../GATEWAY.md) count destination socket drops
observed on later reads. A final burst of drops may go unreported.
The gateway also logged a separate QUIC receive buffer warning in each
run (416 KiB obtained, 7,168 KiB requested). This concerns a different
socket. These observations cannot identify the cause of all missing
echoes. The host buffer settings were left unchanged.

## Download checks

A fresh gateway served [six verified downloads](second-downloads.csv)
of 640 KiB each in one [Exchange test](README.md#compare-download-transports).
The two fixed HTTP/2 transfers took 3.617 and 1.218 s. Fixed HTTP/3 took
10.528 and 12.387 s. Automatic selection used HTTP/3 in the first round
(12.770 s) and HTTP/2 in the second (1.016 s). No session changed paths.
Time includes opening and receiving the body through EOF, excluding
session deletion. Connections could be reused.

The download checks bypass the packet device. The trials cover a short
period, different gateways were measured at different times, and only
two transfers per mode were observed. The results justify keeping
HTTP/2 available on this path. They do not establish a universal default,
a sustained link rate or a cause for disruption on other routes.
