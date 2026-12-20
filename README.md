# Continuity

Continuity runs the VPN gateway on your server and the packet engine on your Mac. **Flow/1** is the protocol between them. Celare owns the menu, profiles, and system routes.

This branch is experimental. Both ends must run Flow/1. Released Celare profiles and Continuity 0.2 gateways use a different protocol. Keep your current VPN installed while testing.

## Try it locally

With Go 1.27.5, Make, and Python 3, run the following from the repository root.

```sh
make test
```

This builds the binaries, tests TCP and UDP, drops packets during a transfer, and pairs a temporary device with a loopback gateway. On macOS it also starts the managed core and checks its connection twice. The tests leave system routes and DNS alone.

## Verify a real gateway

Run `make build` on both hosts. The commands below use `dist/flow/continuity`. Use an empty private directory on each host for the files you create.

1. On the server, run `continuity identity gateway 203.0.113.8` with your actual server IP. For dual stack, pass both IPs separated by a comma.
2. On the Mac, run `continuity identity device 127.0.0.1`.
3. Transfer `device.pem` to the server and `gateway.pem` to the Mac through a trusted channel. Keep each `.key` on the host that created it. Certificates expire after 90 days.

Save this as `gateway.json` on the server. Allow inbound UDP on the chosen port and run `continuity serve gateway.json` from that directory.

```json
{
  "listen": "0.0.0.0:8443",
  "identity": "gateway",
  "devices": [{"certificate": "device.pem", "udp": true}]
}
```

On the Mac, save this as `client.json`, replace the example IP, and run `continuity check client.json`.

```json
{
  "remote": "203.0.113.8:8443",
  "identity": "device",
  "server_certificate": "gateway.pem",
  "udp": true
}
```

`Flow/1 gateway verified` means the two peers authenticated and agreed on permissions. This check leaves routing unchanged. A system tunnel requires a compatible supervisor to pass a packet device or routed sockets to `continuity-core`.

The example allows public TCP ports 80 and 443 and UDP port 443. To add destination ports, set `tcp_ports` or `udp_ports` on the device entry, for example `"tcp_ports": "22,8000-8100"`, and `"extended_ports": true` on the client. Port 53 is reserved for the local resolver.

## What a network observer can see

The client and gateway exchange encrypted records over HTTP/3. A provider can still see the gateway IP, QUIC traffic, timing, and volume. Padding has a bounded cost. It cannot guarantee that traffic is indistinguishable from browsing. The gateway sees destination addresses. Use application encryption such as HTTPS for the onward connection.

[Flow/1 wire format and failure behavior](PROTOCOL.md) · [GPL-3.0-or-later](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES)
