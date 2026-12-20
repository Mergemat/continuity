# Continuity

Continuity runs the VPN gateway on your server and the socket relay on your Mac. **Flow/2** is the protocol between them. Celare owns the menu, profiles, and system routes.

Both Flow/2 binaries build with Go 1.27.5 using **zero third-party modules**. Celare supplies routing, DNS and the macOS interface. This branch is experimental. Update both ends together. Flow/1 and older Continuity gateways cannot serve Flow/2 clients.

## Build offline

```sh
GOPROXY=off go build -o dist/flow/continuity ./cmd/continuity
GOPROXY=off go build -o dist/flow/continuity-core ./cmd/continuity-core
GOPROXY=off go test ./...
```

For the extra binary smoke test, run `make test` with Python 3 installed. It pairs temporary devices on loopback and checks the managed core on macOS. It leaves system routes and DNS alone.

Measure two 1 MiB transfers in each direction on a shared connection, with four short exchanges per round. Each benchmark reports transfer time and mean exchange latency. Upload timing uses acknowledgements from the test receiver. Use fixed bandwidth and delay in an isolated network. On unrestricted loopback the download can finish before the last exchange starts.

```sh
go test ./internal/relay -run '^$' -bench '^BenchmarkFlowMixed(Upload)?$' -benchtime=1x -count=5
```

## Verify a real gateway

Run `make build` on both hosts. The commands below use `dist/flow/continuity`. Use an empty private directory on each host for the files you create.

1. On the server, run `continuity identity gateway 203.0.113.8` with your actual server IP. For dual stack, pass both IPs separated by a comma.
2. On the Mac, run `continuity identity device 127.0.0.1`.
3. Transfer `device.pem` to the server and `gateway.pem` to the Mac through a trusted channel. Keep each `.key` on the host that created it. Certificates expire after 90 days.

Save this as `gateway.json` on the server. Allow inbound TCP on the chosen port and run `continuity serve gateway.json` from that directory.

```json
{
  "listen": "0.0.0.0:8443",
  "identity": "gateway",
  "devices": [{"certificate": "device.pem", "udp": true}]
}
```

For HTTP/3 and other UDP apps, add `"datagrams": true` next to `"listen"` and allow inbound UDP on the same port. Choose a port where both TCP and UDP are free. The gateway fails to start if it cannot bind either socket. Omit both UDP options for a TCP-only listener.

For experiments with ordinary TCP downloads, `"downloads": true` allows the gateway to send part of a response over UDP. It requires a UDP-enabled client and device, with UDP open on the gateway port. The app still uses TCP. Downloads share one validated UDP socket per TLS session. Uploads and connection setup stay on TLS. On lossy paths, Flow can send eight recovery packets per 32 data packets. Short responses can also send duplicates. This option defaults to off while we measure the speed and bandwidth tradeoff.

On the Mac, save this as `client.json`, replace the example IP, and run `continuity check client.json`.

```json
{
  "remote": "203.0.113.8:8443",
  "identity": "device",
  "server_certificate": "gateway.pem",
  "udp": true
}
```

`Flow/2 gateway verified` means the two peers authenticated and agreed on permissions. This check leaves routing unchanged. To route apps through the gateway, follow the [Celare setup](https://github.com/Mergemat/celare/blob/flow/docs/continuity.md).

When both ends support datagrams, the core checks the UDP path while sending initial traffic over TLS. After a successful check, UDP packets can travel independently of TCP stalls. The first packets after a path failure may be lost. After four seconds without confirmation, the next send uses TLS and the client checks UDP again. TCP and new connections still depend on the TLS connection.

The example allows public TCP ports 80 and 443 and UDP port 443. To add destination ports, set `tcp_ports` or `udp_ports` on the device entry, for example `"tcp_ports": "22,8000-8100"`, and `"extended_ports": true` on the client. Port 53 is reserved for the local resolver.

## Changing networks

On a supported network change Celare keeps its tunnel and DNS settings while Flow authenticates the new path. If the check fails, Flow keeps using the previous path while it remains available. A successful change closes connections on the old path, so apps may need to retry requests. An IPv6-only gateway still needs IPv6 connectivity.

## What a network observer can see

Flow/2 uses HTTP/2 over TLS 1.3 with pinned device and server certificates. The gateway IP, port, TLS handshake characteristics, timing and volume are visible. Encrypted content and bounded padding do not guarantee that the connection looks like browsing. The gateway sees destination addresses. Use application encryption such as HTTPS for the onward connection.

[Flow/2 wire format and failure behavior](PROTOCOL.md) · [GPL-3.0-or-later](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES)


Run `go test -v -run 'TestWirePrivacy|TestHTTPControl|TestNoHTTP1Downgrade|TestEncryptedControlLengths' ./internal/relay` to check a synthetic payload and compare the TLS handshake with an ordinary Go HTTPS request on loopback. The control uses an IP URL and the same TLS 1.3 minimum. Tests cover plaintext exposure, the opening TLS record, protocol negotiation and encrypted control sizes. They do not measure an ISP’s classification accuracy.
