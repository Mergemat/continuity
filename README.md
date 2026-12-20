# Continuity

Run a VPN on your Linux VPS and connect from [Celare](https://github.com/Mergemat/celare) on macOS.
Continuity runs the gateway and the Mac packet engine. Celare handles the menu bar, routes and DNS.

[![CI](https://github.com/Mergemat/continuity/actions/workflows/ci.yml/badge.svg)](https://github.com/Mergemat/continuity/actions/workflows/ci.yml)
[Download](https://github.com/Mergemat/continuity/releases/latest) · [Setup guide](INSTALL.md) · [How it works](EXCHANGE.md)

## Pair your VPS

1. On your Mac, install [Celare 0.4.0+](https://github.com/Mergemat/celare/releases/latest) with `brew install --cask mergemat/tap/celare`.
2. In Celare, choose **+ → Set up Continuity**, enter your VPS IP or SSH alias and click **Pair VPS**.
3. After the HTTPS test, right-click **My VPS** to [try it for a minute](INSTALL.md#try-it-with-rollback) if connected. Otherwise, select it and click **Connect**.

You’ll need macOS 14+, a Linux VPS with root SSH access, Python 3.8+ and systemd 247+.
Allow TCP and UDP on port 8443. Celare can install Continuity through Homebrew.
Your private keys stay on their own machines. Pairing leaves your current VPN connected.

In **Advanced**, choose **All public ports** for apps beyond web browsing.
If your new VPS has both IPv4 and IPv6, you can [pair both addresses](INSTALL.md#one-profile-for-ipv4-and-ipv6).
Your [Celare rules](INSTALL.md#routing-and-dns) apply by default. Choose **My rules** in Celare 0.4.1 or later to keep blocks and direct routes.

Prefer Terminal? Replace `YOUR_VPS` with your SSH host.

```sh
brew install mergemat/tap/continuity
continuity setup root@YOUR_VPS --all-ports
```

[Try it with rollback](INSTALL.md#try-it-with-rollback) · [Update](INSTALL.md#update-the-mac-core) · [What a provider can see](PRIVACY.md)

## What to expect

Choose [Session](SESSION.md) in Celare 0.4.8+ to carry proxied apps and DNS over one padded TLS connection.
Right-click your profile and choose **Transport → Session · One connection**. Both ends need Continuity 0.2.9+.
The gateway IP, timing and traffic volume [remain visible](PRIVACY.md).

The default [Exchange protocol](EXCHANGE.md) uses HTTP/3 and HTTP/2 to resume interrupted streams.
With Celare 0.4.4+ and the [updated Mac core](INSTALL.md#update-the-mac-core), a download can
continue when you change networks. The new network must reach the same gateway.
Continuity requires a matching client and gateway. Xray links and mobile clients are unsupported.

The packet integration is experimental. There is no kill switch or independent security audit.
A gateway restart ends open sessions. The paired certificates expire after 90 days.

[Manual install](MANUAL.md) · [Gateway policies](GATEWAY.md) · [Packet core](PACKET.md) · [Build and test](DEVELOPMENT.md) · [Measurements](tools/packet-lab/README.md)

[GPL-3.0-or-later](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES)
