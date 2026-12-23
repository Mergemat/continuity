# Continuity Flow

## Pair a VPS

[Download Celare for Mac](https://github.com/Mergemat/celare/releases/latest). Open **+ → Set up Continuity**, enter your VPS IP or SSH alias, and click **Pair VPS**.

Celare includes the Mac helper and Linux gateway. It installs the gateway over SSH, creates a Flow profile and tests HTTPS without switching your VPN. Select the profile when you're ready to connect.

Use a Linux VPS with root SSH access, systemd 247 or newer, and an x86-64 or ARM64 CPU. Allow inbound **TCP and UDP on 8444** in the VPS and provider firewalls. To use a different port, choose **Advanced** before pairing.

- For a first SSH login or password prompt, choose **Continue in Terminal**. Check the host fingerprint with your VPS provider before trusting it.
- If macOS asks for approval, approve the Flow helper installation.
- **Web only** allows TCP 80 and 443 and UDP 443. **All public ports** adds other public TCP and UDP destinations except port 53.
- Each side generates its own key. Only public certificates cross SSH. Pairings last 90 days. Retrying reuses the same keys and does not extend their lifetime.

The app leaves existing gateways and firewall rules in place. Each new pairing uses a separate systemd service named `continuity-flow-PORT.service`. If that port is busy, choose an unused one.

[Pairing, routing and recovery](https://github.com/Mergemat/celare/blob/main/docs/continuity.md)

## Update an existing gateway

Install the latest Celare, then choose **Update** in the Celare menu if the Mac service needs it. Disconnect from the VPN you want to update or switch to another one. Right-click its profile and choose **Update Gateway…**. Confirm the SSH destination and click **Update Gateway**.

Celare checks the installed version and both public certificates. A current gateway passes through the HTTPS test without a restart. An older managed gateway restarts on its existing port. Celare keeps the keys, name, access and routing rules and moves older pairings to Flow. The VPS restores its previous files if startup or verification fails. If SSH is interrupted, retry to confirm the result. Updating does not renew the pairing.

To check the version from Terminal without installing anything, use the bundled Mac command with your SSH alias and exact profile name.

```sh
continuity setup HOST --name "PROFILE" --upgrade-gateway --check
```

Omit `--check` to update. The command prompts for confirmation.

## Development

Run `make test` for the race tests and local gateway checks. On a Mac, `make release VERSION=...` builds the two Linux archives and a universal Mac archive with the matching gateway binaries and packet core. The Mac command verifies their checksums before use.
