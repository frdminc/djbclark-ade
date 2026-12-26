# Post-Migration-Assistant leftovers sweep

Repeatable, public-safe sweep for leftovers after moving between Macs with Apple Migration Assistant, especially across back-to-back moves. Pair this generic checklist with any host- or site-specific notes kept outside public repos. Never commit credentials, private keys, or vault item identifiers into a fixups ledger or repository.

## 1. Per-move single-source fixups ledger

Create one dated ledger per move on the destination Mac (for example, `~/.local/state/migration-<host>-fixups.md`), keeping prior moves readable rather than overwriting past decisions.

- Track every item with one status (`verified`, `open`, `deferred`, or `closed`), the command evidence, and the date.
- Reconcile source and destination copies before back-to-back moves. Migration Assistant carries `~/.local/state/` forward, so a stale source note propagates superseded instructions to the next Mac.
- Verify the active host identity (`hostname`, `id -u`, `sysctl -n kern.boottime`) before logging results when switching hosts or remote sessions.

## 2. UID-change cascade and launchd domain

A replacement Mac can reuse the same hostname and short name while assigning a different numeric UID (for example, `501` → `502`).

```sh
hostname
scutil --get ComputerName
scutil --get LocalHostName
scutil --get HostName
id -un; id -u
```

- Always target `gui/$(id -u)/...` for `launchctl print`, `bootout`, and `bootstrap` — never hardcode `gui/501`.
- Verify launchd user `PATH` (`launchctl getenv PATH`) matches the login-shell `PATH`; re-apply through the owning configuration tool and reboot if drifted.

## 3. System extensions, DriverKit, and input traps

Inspect every registered extension first:

```sh
systemextensionsctl list
```

- Confirm stale `[terminated waiting to uninstall on reboot]` entries clear after a reboot.
- **`[activated waiting for user]` (`nonRemovableOnlyFromUI`):** Approval and removal must happen interactively in System Settings → General → Login Items & Extensions → Driver Extensions (with Touch ID / admin auth), then reboot.
- **`[activated enabled]` with dead virtual HID keyboard ([pqrs-org/Karabiner-Elements#4587](https://github.com/pqrs-org/Karabiner-Elements/issues/4587)):** A stale DriverKit CDHash mismatch can show `activated enabled` while remapping is dead. Check both the service log and `ioreg`:

```sh
tail -20 /var/log/karabiner/virtual_hid_device_service.log   # want no repeating "virtual_hid_keyboard is not ready"
ioreg -l | rg -i 'Karabiner'                                # want a virtual HID keyboard node, not only IOUserClientCreator
```

  When wedged, deactivate via the vendor manager, reboot, and re-approve:

```sh
sudo "/Applications/.Karabiner-VirtualHIDDevice-Manager.app/Contents/MacOS/Karabiner-VirtualHIDDevice-Manager" deactivate
```

- On a clean pre-migration uninstall, confirm `systemextensionsctl list` no longer lists the extension after reboot before removing root support and log leftovers (`/Library/Application Support/org.pqrs`, `/var/log/karabiner`).
- Inspect destination hardware IDs and update any device-scoped rules or passthrough profiles pinning the old keyboard or trackpad `ProductID`:

```sh
ioreg -l -r -c IOHIDDevice | rg -i '"Product" = |"ProductID" = |"VendorID" = |"PrimaryUsage'
```

- Check per-host macOS modifier mappings for stale `ByHost/.GlobalPreferences.<UUID>.plist` overrides conflicting with remappers:

```sh
defaults -currentHost read -g | rg -i modifiermapping
```

## 4. VPN, reverse-proxy, cask self-update, and SSH leftovers

- Remove duplicate legacy CLI formulae when using a GUI VPN cask.
- **Cask self-update trap:** `brew uninstall --cask --zap <cask>` can leave `/Applications/<App>.app` and `/Library/<App>` behind after an in-app self-update. Verify those paths are gone (removing stale root leftovers only with admin approval), then reboot to clear terminated network extensions.
- **Route snapshot and diff:** Save a Serve/Funnel or reverse-proxy route snapshot before and after identity changes (for example, `tailscale serve status --json`), diff route-by-route, confirm single-owner public endpoints are published by only one host, check that disabled proxies do not collide with live ports, and test TLS and HTTP from both a VPN peer and off-network where public.
- **Cached hostnames and VPN IPs:** Inspect user LaunchAgents and daemon configs for cached old hostnames or VPN IPs and regenerate them from their owning manager or template. Update remote `authorized_keys` IP filters and host/port registries after an address change.
- **SSH host keys and `BatchMode`:** Verify the destination has a unique SSH host key (not cloned from the source), update peer `known_hosts`, test non-interactive access across reachable peers, pin an explicit authorized passphrase-free key in `~/.ssh/config` if a GUI SSH agent breaks `BatchMode`, and delete temporary `~/.ssh/*.bak-*` files once verified:

```sh
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes <host> true
```

## 5. TCC and privacy verification rule

When an audit tool cannot open the system TCC database, it can emit false `missing` rows for working binaries. Never request manual System Settings clicks on an unreadable-DB audit alone — prove the real consumer instead:

- Check `launchctl print "gui/$(id -u)/<label>"` for recent runs and exit code `0`.
- Check the consumer's index or database mtime.
- Confirm a safe read or lookup returns hits under TCC-protected paths (for example, `~/Library/Mail`, `~/Library/Safari`, `~/Library/Messages`), or verify the consumer's own permission status log.
- Triage orphan rows from the retired Mac with reviewable audit tooling (always inspect any generated cleanup script before running it). Never copy or hand-edit the system TCC database.

## 6. Agent and toolchain hook and symlink drift

After migration or bulk updates:

- Check that tool checkouts are current (`git status -sb`) and run their check or reconcile commands.
- Inspect agent settings files (for example, `~/.claude/settings.json`) and hook directories (for example, `~/.claude/hooks/`) for deleted upstream hook references and dangling symlinks — link installers that only add missing files can miss removed hooks.
- Confirm every configured hook script exists and is executable on disk, then smoke-test a fresh session.

## 7. Pre-retirement backup verification

Do not retire or wipe the source Mac until the destination completes a fresh backup and sample restore.

- Check Time Machine (Migration Assistant leaves it unconfigured on the destination) and attached disks:

```sh
tmutil destinationinfo
ls -la /Volumes
```

- Verify third-party backup tools' destinations, SSH keys, permissions, and completed runs — migrated preferences alone are insufficient.
- Run value-free status checks on any credential-broker backups.
- Audit local repositories for unpushed commits, dirty trees, and leftover worktrees.
- Remove temporary `*-backup-*` staging folders only after acceptance.
