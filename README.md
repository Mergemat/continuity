# Continuity experiment

This package moves one finite, ordered byte stream between two established
TLS sessions. It runs only in tests. There is no public listener, client
profile, routing change or server deployment.

## Assumptions

The caller supplies two independent, dedicated, already handshaken TLS 1.3
connections. Both endpoints must verify certificates against their own
trust policy, require client authentication and authorize the same user.
Each endpoint checks that both connections have a verified chain and the
same peer leaf certificate. The caller also supplies a receiver context
with a deadline and a finite source and destination that will not hang.

The two paths need separate reachable addresses to tolerate loss of an IP.
Two ports on one IP share that failure. The protocol makes no traffic
classification or censorship-resistance claim. It does not conceal IPs,
TLS handshakes, packet lengths or timing.

## Wire format inside TLS

* Both sides order the paths as primary then standby. For each path derive
  32 bytes using the [TLS exporter](https://www.rfc-editor.org/rfc/rfc8446#section-7.5)
  with label `EXPORTER-Celare-Continuity-v1` and empty context. The first
  bytes sent on each used path are SHA-256 of the two ordered outputs.
  This binds the particular pair even if other sessions share a certificate.
* Each record is a big-endian uint64 sequence starting at 1, a big-endian
  uint32 byte length and up to 65,536 bytes. Length zero terminates the
  transfer. The receiver sends the uint64 sequence after a complete write.
* The sender keeps 16 outstanding records. On a network error, timeout or
  bad acknowledgement, it retires the primary and replays the outstanding
  window on the standby once. No source seek is required.
* The receiver serializes commits across paths, acknowledges identical
  repeats within the window, and rejects a conflicting record or gap on
  that path. A short destination write poisons the whole transfer.
  Both connections close after the last acknowledgement. The receiver
  keeps the standby available until the sender closes it or retries.

## Boundaries

The receiver and its in-memory state must survive the path failure.
There is no persistence or general exactly-once guarantee. Both paths
failing can leave a written prefix or an uncertain final acknowledgement.
The receiver cannot undo bytes already consumed by an application.
This prototype is one-way and designed for finite inputs. It has no TUN
or UDP support, congestion controller of its own, address discovery,
standby replenishment, or automatic pairing service. It needs a security
review and real-network testing before deployment.

Run `go test -race -count=3 ./...` from the repository root.
The tests use ephemeral credentials and loopback TCP only.
