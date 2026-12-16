# Pair a Mac with your VPS

You need macOS 14+, Celare 0.3.1+ and an administrator account.
The gateway runs on Linux x86_64 or arm64 with systemd 247+, Python 3.8+, trusted CA certificates
and HTTPS access to GitHub releases. Ubuntu 24.04 is a good starting point.

## From Celare

Check that `ssh root@YOUR_VPS` works and verify the server's host key. Allow inbound **8443 on both TCP and UDP**
in the host and provider firewalls. Use your existing SSH login. Setup doesn't edit SSH or firewall settings.

1. Open Celare → **+** → **Set up Continuity**. Enter the IP or SSH alias and choose a name.
2. Under **Advanced**, keep **Web only** for public TCP 80/443 and UDP 443, or select
   **All public ports** for other apps. Review [separate routing](#routing-and-dns) if you use rules.
3. Click **Pair VPS** and approve the macOS prompt. Celare can install or update the
   Continuity helper through Homebrew. With an existing SSH key and verified host the
   rest is automatic. For password authentication or a new host key, choose **Continue in Terminal**.
4. Look for the profile in the menu. Selecting it while connected immediately changes your VPN.
   To test with a deadline, use [timed rollback](#try-it-with-rollback).

If the app and the background service have different versions, update the service
in Celare first. Replacing it can briefly interrupt an active connection.

## From Terminal

```sh
brew install --cask mergemat/tap/celare
brew install mergemat/tap/continuity
continuity setup root@YOUR_VPS --all-ports
```

Already have Celare? Check `celare version`. If it is older than 0.3.1, upgrade with
`brew upgrade --cask mergemat/tap/celare` when a brief VPN interruption is safe.
For direct downloads, use the [manual guide](MANUAL.md#1-verify-the-downloads).
Run `./continuity setup root@YOUR_VPS --all-ports` beside the extracted `continuity-core`.
Mac binaries are ad hoc signed and have no Apple notarization.

**What changes** — the Mac asks for administrator approval to install `/Library/PrivilegedHelperTools/continuity-core`.
The VPS downloads the matching Linux archive, checks its SHA-256 against the value built into the Mac CLI
and starts `continuity-gateway.service` with a dedicated systemd identity.
The machines exchange public certificates through SSH. Celare saves **My VPS** and tests HTTPS through it.
Setup does not connect the system tunnel.

| To change | Use at first setup |
| --- | --- |
| Profile name | `--name "Home"` |
| Busy port | `--port 9443` and allow TCP and UDP 9443 |
| SSH port | `--ssh-port 2222` or use a configured root SSH alias |
| NAT | Use the public IP as your SSH host, or pass `--address PUBLIC_IP` for an alias. Forward both protocols to the same port on the VPS |
| Traffic | Omit `--all-ports` to restrict the device to public TCP 80/443 and UDP 443 |
| Separate routing | `--full-tunnel` ignores shared rules, including blocks, for this profile |
| Preview | `--dry-run` prints the plan and exits before login or file changes |

`--all-ports` grants this device access to public TCP and UDP destinations except port 53.
DNS uses the tunnel. The gateway still listens on one port. ICMP and private destinations are unsupported.
Use the [manual guide](MANUAL.md) for multiple devices, custom port lists or dual-stack failover.

## Routing and DNS

**Use separate routing** creates a full tunnel for just the new profile.
While it is selected, your global rules **including blocks and direct routes** do not run.
It sends DNS over HTTPS to 1.1.1.1 through the tunnel. It never rewrites the global rules
or changes routing for another profile. If you depend on a block, leave the option off.

Without separate routing, setup requires the proxy default, no split rules and one
public IP-based DNS-over-HTTPS server. When settings conflict, setup waits for you to
opt in. In Terminal you can choose `--full-tunnel` explicitly. Using `--yes` alone never
allows a rule override. To check the saved choice, run `celare nodes list`.

## Try it with rollback

In Celare, choosing a new profile while connected immediately switches your VPN. For a reversible test, run

```sh
celare connect "My VPS" --confirm 60s
```

Check the apps you use, then run `celare confirm ID` with the ID printed by the command.
Run `celare revert ID` or let the minute expire to roll back. Keep a separate way to reach the VPS.
There is no kill switch.

## If setup stops

- **SSH failed.** Check the same destination with `ssh` first. The installer needs an existing root session. An SSH alias can point to a custom key and port.
- **Clock check failed.** Retry after a slow SSH prompt. If it repeats, synchronize the clocks on both machines before pairing.
- **Split rules.** Review [routing and DNS](#routing-and-dns) and use `celare rules list` to see which rules you would skip.
- **Service unavailable.** Check `celare service status`. If needed, `celare service install` installs or updates the Mac helper and may interrupt a running VPN.
- **Profile saved but probe failed.** Run `celare nodes test "My VPS" --timeout 15s`. The check uses Google's HTTPS connectivity endpoint. To try a different site, add `--url https://example.com/`. A successful probe verifies a request through the profile. It doesn't verify every UDP path or system-wide routing.
- **Gateway unavailable.** On the VPS run `systemctl status continuity-gateway` and `journalctl -u continuity-gateway -n 40 --no-pager`. Check firewall rules for both transports.

Retry with the same command, options and SSH destination. A matching install reuses its keys and profile.
Setup refuses to replace a different gateway, device certificate or existing profile.

## Maintenance and removal

The VPS keeps state under `/opt/continuity-gateway/state`. The Mac stores the pairing in
`~/.config/celare/continuity/mac-…/`. Keep both directories private.
Setup pairs one Mac per gateway for 90 days. Repeating setup does not renew certificates.
Check dates with `openssl x509 -in FILE.pem -noout -enddate`.
For [manual rotation](MANUAL.md#maintenance), schedule downtime and keep a verified backup of both sides.
Changing managed files makes the automated installer stop on the next run.

To retire the gateway, first disconnect or switch profiles. On the VPS run
`systemctl disable --now continuity-gateway.service`. To finish uninstalling, archive the state privately,
remove only the installer-owned `/etc/systemd/system/continuity-gateway.service` and
`/opt/continuity-gateway`, then run `systemctl daemon-reload`. On the Mac, remove **My VPS** from Celare.
Keep the core if other profiles use it. Uninstalling the Homebrew formula leaves the protected core
and private device files in place.
