# Pair a Mac with your VPS

You need macOS 14+, Celare 0.4.0+ and an administrator account.
The gateway runs on Linux x86_64 or arm64 with systemd 247+, Python 3.8+, trusted CA certificates
and HTTPS access to GitHub releases. Ubuntu 24.04 is a good starting point.

## From Celare

Check that `ssh root@YOUR_VPS` works and verify the server's host key. Allow inbound **8443 on both TCP and UDP**
in the host and provider firewalls. Use your existing SSH login. Setup doesn't edit SSH or firewall settings.

1. Open Celare → **+** → **Set up Continuity**. Enter the IP or SSH alias and choose a name.
2. Under **Advanced**, keep **Web only** for public TCP 80/443 and UDP 443, or select
   **All public ports** for other apps. Keep [shared routing](#routing-and-dns) to use your rules.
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

Already have Celare? Check `celare version`. If it is older than 0.4.0, upgrade with
`brew upgrade --cask mergemat/tap/celare` when a brief VPN interruption is safe.
For direct downloads, use the [manual guide](MANUAL.md#1-verify-the-downloads).
Run `./continuity setup root@YOUR_VPS --all-ports` beside the extracted `continuity-core`.
Mac binaries are ad hoc signed and have no Apple notarization.

**What changes** — the Mac asks for administrator approval to install `/Library/PrivilegedHelperTools/continuity-core`.
The VPS downloads the matching Linux archive. It checks both the archive and the extracted
executable against separate SHA-256 hashes built into the Mac CLI. It then starts `continuity-gateway.service` with a dedicated systemd identity.
The machines exchange public certificates through SSH. Celare saves **My VPS** and tests HTTPS through it.
Setup does not connect the system tunnel.

| To change | Use at first setup |
| --- | --- |
| Profile name | `--name "Home"` |
| Busy port | `--port 9443` and allow TCP and UDP 9443 |
| SSH port | `--ssh-port 2222` or use a configured root SSH alias |
| IPv4 and IPv6 | [Pair both addresses](#one-profile-for-ipv4-and-ipv6) with `--alternate` |
| NAT | Use the public IP as your SSH host, or pass `--address PUBLIC_IP` for an alias. Forward both protocols to the same port on the VPS |
| Traffic | Omit `--all-ports` to restrict the device to public TCP 80/443 and UDP 443 |
| Separate routing | `--full-tunnel` ignores shared rules, including blocks, for this profile |
| Preview | `--dry-run` prints the plan and exits before login or file changes |

`--all-ports` grants this device access to public TCP and UDP destinations except port 53.
The gateway listens on one port. It does not forward ICMP or private destinations. Local direct routes work on the Mac.
New pairings [adjust connection capacity](GATEWAY.md#connection-capacity) automatically
with Continuity 0.2.1 or later. Existing device quotas stay in place.
Use the [manual guide](MANUAL.md) for multiple devices or custom port lists.

## One profile for IPv4 and IPv6

For a **new gateway**, put the VPS’s public IPv4 in the first field and its public IPv6
in **Advanced → Second IP**. Either order works. Use Celare 0.4.3 or later for these fields
and Continuity 0.2.4 or later for setup.

From Terminal, replace both example IPs with yours.

```sh
continuity setup root@192.0.2.10 --alternate 2001:db8::10 --all-ports
```

- Both addresses must be assigned directly to the VPS. The installer checks them with
  `ip -j address show` from iproute2. Allow the same TCP and UDP port on both.
- SSH must reach the first address directly. With an SSH alias, add `--address`
  followed by the first IP. For a VPS behind NAT, use one public IP instead.
- Setup signs one gateway certificate for both IPs and saves a single profile.
  Reuse both addresses in the same order on retries and upgrades. Setup cannot
  add an IP to an existing pairing or replace its certificate.

If a network loses one route, the core can retry the other address on the current
interface. Both IPs reach the same server. A handoff can still pause a stream or
drop UDP packets. A failed VPS takes both addresses offline.

## Routing and DNS

**Celare 0.4.0 and Continuity 0.2.0 or later use your existing rules by default.**
Celare applies its ordered rules, including IP and domain lists, before sending
proxy traffic to Continuity. Direct traffic uses your network. Blocked traffic
stops on the Mac. A failed proxy connection has no automatic direct retry.

Use one public IP-based DNS-over-HTTPS server for global DNS and for any proxy
rule with its own resolver. The default is `https://1.1.1.1/dns-query`. A direct
rule can use a local resolver. Its DNS traffic then leaves on your own network.
The gateway check tests the tunnel separately from these routing decisions.

In Celare 0.4.1 or later, leave **Advanced → Routing → My rules** selected to keep your blocks and direct routes.
**Full tunnel** (`--full-tunnel`, called **Use separate routing** in 0.4.0) skips all global rules, including blocks,
for that profile and sends DNS to 1.1.1.1 over HTTPS through the tunnel.
Leave it off to keep your rules. Existing full-tunnel profiles keep their choice.
Celare 0.3.x cannot run split rules with Continuity. Upgrade the app and service
together to use shared rules. Setup never silently removes your rules.

## Try it with rollback

While connected in Celare 0.4.5+, right-click **My VPS** and choose **Try for 1 Minute**.
A regular click switches immediately. Trials use your routing rules and can interrupt open connections.

After an HTTPS check, choose **Keep** or **Revert**. If the check fails or the timer runs out,
Celare tries to restore your previous VPN even if the menu is closed. If it cannot reconnect,
it disconnects. There is no kill switch.

In Terminal, replace `Home` with the active profile name.

```sh
celare connect --try-from="Home" --probe https://www.gstatic.com/generate_204 -- "My VPS"
```

Run `celare confirm ID` or `celare revert ID` with the returned ID.
Earlier versions have a simpler timer with `celare connect --confirm 60s -- "My VPS"`.

## If setup stops

- **SSH failed.** Check the same destination with `ssh` first. The installer needs an existing root session. An SSH alias can point to a custom key and port.
- **Clock check failed.** Retry after a slow SSH prompt. If it repeats, synchronize the clocks on both machines before pairing.
- **Routing conflict.** Check the app and service versions, then review [routing and DNS](#routing-and-dns). Keep shared rules enabled if you rely on blocks.
- **Service unavailable.** Check `celare service status`. If needed, `celare service install` installs or updates the Mac helper and may interrupt a running VPN.
- **Profile saved but probe failed.** Run `celare nodes test "My VPS" --timeout 15s`. The check uses Google's HTTPS connectivity endpoint. To try a different site, add `--url https://example.com/`. A successful probe verifies a request through the profile. It doesn't verify every UDP path or system-wide routing.
- **Gateway unavailable.** On the VPS run `systemctl status continuity-gateway` and `journalctl -u continuity-gateway -n 40 --no-pager`. Check firewall rules for both transports.

Retry with the same command, options and SSH destination. A matching install reuses its keys and profile.
Setup refuses to change a saved routing mode, replace a different gateway or overwrite an existing profile.
If the saved routing differs, check the profile before choosing its mode again.
A saved profile must still have its device identity, original gateway certificate
and known SSH host key. If a file is missing, restore the original pairing from
a trusted backup. Setup cannot reset the pin for a saved profile.

Continuity 0.2.9 can recheck 0.2.1–0.2.4, 0.2.6 and 0.2.8 pairings. A normal retry
verifies the running gateway, executable, permissions and certificates. It
leaves that server version installed.

## Use one connection

[Session](SESSION.md) shares one TLS connection across proxied apps and DNS.
It needs Celare 0.4.8+ and Continuity 0.2.9+ on the Mac and VPS.
For a new pairing use `continuity setup root@YOUR_VPS --session`.
For an existing one, [update the Mac core](#update-the-mac-core) and
[upgrade the gateway](#upgrade-a-paired-gateway) with the original pairing options.
Then right-click the profile in Celare and select **Transport → Session · One connection**.
Celare verifies support before saving your choice. It takes effect on the next connection.
For later gateway upgrades, include `--session` when it is enabled on the saved profile.

## Switching networks

Exchange supports live handoff with Celare 0.4.4+ and a 0.2.6+ Mac core.
Session may need to reconnect after a change of network interface.
When you change networks the Mac checks the new route to your gateway
before moving traffic. It can resume active downloads without reconnecting
to the destination. Some apps may still need to retry. An IPv6-only
profile needs IPv6 on the new network. See [pairing both addresses](#one-profile-for-ipv4-and-ipv6)
when setting up a new gateway.

## Update the Mac core

Homebrew updates the command line tools. Celare uses a separate protected
copy of the packet core. With Continuity 0.2.3 or later, update that copy
without signing in to the VPS.

```sh
brew upgrade mergemat/tap/continuity
continuity core status
continuity core update
```

The status check is local and read-only. The update asks for administrator
approval only if the installation must change. It verifies the bundled core
against the CLI’s checksum and checks the installed copy. Celare uses it on
your next Continuity connection. Existing sessions, keys and routes stay in place.

## Upgrade a paired gateway

The installer updates only a matching, managed gateway. **A restart ends open
Continuity sessions.** Use an independent SSH connection and choose a quiet
moment. Confirm you can reach the original SSH host before upgrading.

On the paired Mac, update the Homebrew formula and repeat your original setup
command with `--upgrade-gateway`. Keep the same SSH destination, profile name,
ports, public addresses and access policy. Omit `--full-tunnel`. This operation
leaves your Mac core, profile, routes and certificates alone.

```sh
brew upgrade mergemat/tap/continuity
continuity setup root@YOUR_VPS --all-ports --upgrade-gateway
celare nodes test "My VPS" --timeout 15s
```

Use `--all-ports` only if you originally chose **All public ports**. If the
installer reports a mismatch, check the original command and SSH host key.
Keep both sets of pairing files intact.

The installer checks both the Linux archive and its executable before
restarting the service. It restores the original executable if the new process
fails to bind TCP and UDP on each address. After an interrupted update, repeat the exact
upgrade command. If it reports that the original version was restored, run it
once more to install the update. Repeating a completed upgrade verifies it
without another restart. This cannot renew an expired certificate.

## Maintenance and removal

The VPS keeps state under `/opt/continuity-gateway/state`. The Mac stores the pairing in
`~/.config/celare/continuity/mac-…/`. Keep both directories private.
Setup pairs one Mac per gateway for 90 days. Repeating setup does not renew certificates.
The earlier of `device.pem` and `gateway.pem` determines the deadline. Celare
and `celare nodes list` warn in the last seven days. Check either date with
`openssl x509 -in FILE.pem -noout -enddate`.

After expiry, a connection may still appear to work until a new handshake
is needed. Check the clocks on both machines. Keep independent SSH access
and a verified backup on each side. Setup and gateway upgrades cannot
replace the pair. Renaming the profile alone still uses the same identity.

To keep automated management, pair a fresh VPS under a different SSH
destination and profile name, then test it before retiring the old gateway.
For [manual rotation](MANUAL.md#maintenance) on the same VPS, schedule
downtime and verify both new public pins. Changing managed files makes
the automated installer stop on the next run.

To retire the gateway, first disconnect or switch profiles. On the VPS run
`systemctl disable --now continuity-gateway.service`. To finish uninstalling, archive the state privately,
remove only the installer-owned `/etc/systemd/system/continuity-gateway.service` and
`/opt/continuity-gateway`, then run `systemctl daemon-reload`. On the Mac, remove **My VPS** from Celare.
Keep the core if other profiles use it. Uninstalling the Homebrew formula leaves the protected core
and private device files in place.
