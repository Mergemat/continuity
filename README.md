# Continuity

Run a VPN on your Linux VPS and connect from [Celare](https://github.com/Mergemat/celare) on macOS.
Continuity runs the gateway and the Mac packet engine. Celare handles the menu bar, routes and DNS.

[![CI](https://github.com/Mergemat/continuity/actions/workflows/ci.yml/badge.svg)](https://github.com/Mergemat/continuity/actions/workflows/ci.yml)
[Download](https://github.com/Mergemat/continuity/releases/latest) · [Setup guide](INSTALL.md) · [How it works](EXCHANGE.md)

## Get connected

On a Mac running macOS 14 or later, replace `YOUR_VPS` with the IP or hostname you use for SSH.
Use a Linux VPS with root SSH, Python 3.8+ and systemd 247+. Allow **TCP and UDP 8443** in your firewall.

```sh
brew install --cask mergemat/tap/celare
brew install mergemat/tap/continuity
continuity setup root@YOUR_VPS --all-ports
```

Setup shows a plan, installs the gateway over SSH, pairs this Mac, and tests **My VPS**.
Each private key stays on the machine that created it. No JSON or certificate copying.

In Celare, select **My VPS**. Click **Connect** if disconnected. If a VPN is already active,
selecting the profile switches it immediately. [Try a 60-second rollback instead](INSTALL.md#try-it-with-rollback).

- **Web only** — omit `--all-ports` for TCP 80/443 and UDP 443. With it, apps can use public TCP and UDP ports except 53, reserved for tunnel DNS.
- **Existing Celare setup** — use version 0.3.0 or later. Split rules are incompatible. Setup asks before removing the default LAN exception and leaves custom rules alone.
- **Preview** — run `continuity setup root@YOUR_VPS --all-ports --dry-run` without contacting the server.

## What to expect

Continuity uses its own [Exchange protocol](EXCHANGE.md) over HTTP/3 and HTTP/2 to resume interrupted streams.
It requires a matching client and gateway. Xray links and mobile clients are unsupported.

The packet integration is experimental. There is no kill switch or independent security audit.
A gateway restart ends open sessions. The paired certificates expire after 90 days.

[Manual install](MANUAL.md) · [Gateway policies](GATEWAY.md) · [Packet core](PACKET.md) · [Build and test](DEVELOPMENT.md) · [Measurements](tools/packet-lab/README.md)

[GPL-3.0-or-later](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES)
