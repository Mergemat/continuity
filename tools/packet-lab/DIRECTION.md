# Where the delay accumulated, 15 December 2026

In [six timed batches](direction.csv) on the IPv6 route, the echo
service wrote **560 of the 606 missing replies** successfully. A further
46 requests were absent at the service when the separate receipt query
ran. The client verified 3,714 of 4,320 echoes, including 2,248 within
one second of their own send time. Neither side recorded duplicates.

Each run used the same stock core and gateway from `aa4b1f5` with the
test-only [timing extension](README.md#longer-udp-batches). HTTP/3
selective retry carried 720 probes of 960 bytes after a successful warmup.
A fresh core ran each batch. All six shared the same temporary gateway.
The application accepted replies for four seconds after its final write.

| Run | Packets/s | ≤1 s | By cutoff | RTT p95, ms | Request extra p95, ms | Reply extra p95, ms | Client drops |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 100 | 208 | 553 | 4,885 | 2,619 | 2,140 | 25 |
| 2 | 50 | 157 | 594 | 3,919 | 55 | 3,645 | 0 |
| 3 | 25 | 703 | 719 | 879 | 56 | 618 | 0 |
| 4 | 25 | 711 | 718 | 768 | 127 | 461 | 0 |
| 5 | 50 | 360 | 699 | 2,611 | 1,801 | 2,003 | 0 |
| 6 | 100 | 109 | 431 | 3,848 | 1,116 | 3,312 | 0 |

**Extra delay** measures variation above each direction's fastest
observed sample in that run. It cancels constant clock offsets. It cannot
measure absolute one-way latency. Only matched replies contribute to
percentiles and the two p95s can come from different packets. The
echo service spent under 17 microseconds between receiving and preparing
each matched reply. That interval excludes its socket write, the
gateway relay's queues and transport work.

In run 2 the client read all 721 local packets including warmup and had
no slow sends. Most variation occurred after the echo service prepared
the reply. In run 1 local overflow and up to 2,983 ms of client queue
wait also contributed. These runs cannot attribute a delay to a specific
network, machine or carrier. The [earlier pacing trials](QUEUES.md#slower-pacing-with-the-stock-buffer)
also show large differences at a fixed offered rate.
