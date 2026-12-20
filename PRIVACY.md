# What a network provider can see

Continuity protects traffic between the Mac packet core and the Linux gateway.
Someone who can see the connection can still recognize a long-lived connection to a VPS,
classify its traffic, throttle it or block the address.

## Who sees what

| Observer | Visible information |
| --- | --- |
| Wi-Fi operator or access provider | Your IP, gateway IP and port, TCP or UDP, connection times, packet sizes, direction and handshake metadata. Exchange can use both on 8443. Session uses TCP. |
| VPS and its operator | Device certificate, destination addresses and ports, traffic sizes and any plaintext forwarded beyond the gateway. Use end-to-end HTTPS for sensitive requests. |
| DNS resolver | Queries sent to that resolver and the source IP of the chosen route, either the gateway or your own network. |
| Destination | The gateway's outgoing IP for tunneled traffic. Logins, cookies and app identifiers still identify you. |

## What protects the connection

Each endpoint generates its own Ed25519 key. Setup exchanges public certificates over SSH.
Check the SSH host key independently on first use. The app requires a previously trusted
host for automatic login. Interactive sign-in stays in Terminal.

Both HTTP/3 over QUIC and HTTP/2 over TCP use TLS 1.3. Each side verifies the other
side's leaf certificate and checks its SHA-256 pin. The client also verifies the gateway
IP. Changing transport keeps those checks in force. Session tickets are disabled.
The gateway rejects multiple enrolled devices sharing a key. Paired certificates last
up to 90 days. Plan [renewal](INSTALL.md#maintenance-and-removal) before expiry.

With a literal gateway IP, the tested clients send no server name in the outer handshake.
The offered application protocols are visible. An observer can also read the
[Initial packets of QUIC](https://www.rfc-editor.org/rfc/rfc9312.html#section-2.2).
The protocol uses real HTTPS, and its handshake and traffic patterns can differ from a
browser's. [TLS 1.3 has limits against traffic analysis](https://www.rfc-editor.org/rfc/rfc8446.html#appendix-E.3).
[Session](SESSION.md) requires a hybrid TLS key exchange on both ends and
carries all proxied flows on one HTTP/2 request. It batches small writes and adds
bounded random padding before encryption. Size distributions can still reveal
patterns. It retains up to 4 MiB or 8,192 records of unencrypted data per peer
in memory to recover from short interruptions. Each record expires within
15 seconds even during continuous transfers. The legacy checker's padding options are separate.

With Exchange, during a slow download the core can request a short sample from the same
gateway over a second transport. The extra traffic and timing are visible
to a network observer. The cursor and offset are inside TLS. The core
keeps recent delivery rates and route availability in memory for the
current device pool, without retaining a list of destinations.

When you change networks Exchange can contact the paired gateway through
both interfaces briefly. Each network can observe its own connection.
The gateway can link the two addresses through the same device
certificate and session. The interface name and index stay on the Mac.

The gateway suppresses per-connection HTTP library logs, which can contain
peer addresses and handshake details. Service failures still reach the operator.
The VPS host, operating system and network can record their own traffic metadata.

## DNS and disconnects

With shared rules, Celare handles system DNS and routes queries according to
your policy. A direct rule exposes the destination to your network. A direct
DNS resolver also sees your own IP. Unencrypted direct DNS can reveal names
to the network. Applications can use a different DNS resolver.

In packet mode the core reserves TCP and UDP port 53 for its virtual DNS endpoints.
It sends [DNS over HTTPS](https://www.rfc-editor.org/rfc/rfc8484.html#section-8) through
the authenticated tunnel. A failed upstream lookup returns a DNS error. The core
has no direct resolver fallback. Programs that use their own encrypted DNS may
contact another resolver through the tunnel.

Celare has **no kill switch**. During startup, switching, a crash or a failed restart,
macOS can use its ordinary network. More specific routes and sockets explicitly bound
to another interface can also bypass the tunnel. Pairing checks one HTTPS request
in isolation. It leaves the current connection active. A successful check says
nothing about apps that send traffic outside the tunnel.

## Repeat the checks

From this repository, with the Go version in `go.mod`, run

```sh
go test -race -count=1 ./internal/identity
go test -race -count=1 -v -run '^TestExchangeWire' ./internal/link
go test -race -count=1 -run '^TestPacketDNS' ./internal/relay
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
```

The first three commands use test identities and local fixtures. The last command
consults the Go vulnerability database. The [wire tests](internal/link/privacy_test.go)
check both directions below the TLS and QUIC layers on loopback. They verify the
negotiated protocol and peer credentials, check for eight literal markers including
the target and payloads, and corrupt one encrypted response. They require byte-exact
delivery after recovery. These checks catch regressions. They cannot prove that a
provider will fail to recognize traffic. No independent audit has been performed.
