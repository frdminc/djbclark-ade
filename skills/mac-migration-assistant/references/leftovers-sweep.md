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

- Resolve the target account and launchd domain first: use `system` for root LaunchDaemons and `gui/$TARGET_UID` for a logged-in user's LaunchAgents (`TARGET_UID="$(id -u "$TARGET_USER")"`; never hardcode `501`, and never assume `$(id -u)` matches the target user under `sudo` or another account).
- Distinguish **service targets** from **domain + plist paths**: use `gui/$TARGET_UID/$LABEL` or `system/$LABEL` with `launchctl print` and single-service `bootout`, and pass the domain plus plist path (`launchctl bootstrap "gui/$TARGET_UID" "$PLIST_PATH"` or `launchctl bootout "gui/$TARGET_UID" "$PLIST_PATH"`) when loading or unloading a plist. Never run `launchctl bootout` against a bare `gui/$TARGET_UID` domain target — that tears down the entire login session.
- Do not treat `launchctl getenv PATH` alone as proof of a job's `PATH`: it inspects only the caller's launchd context, not a plist's `EnvironmentVariables` or interactive shell profiles. Inspect the service's effective environment via `launchctl print "$SERVICE_TARGET"` and verify actual binary resolution inside a run in that service context; re-apply through the owning configuration tool and reload the affected job if drifted (ordinary per-job `PATH` repairs do not necessarily require a reboot; reboot only when updating launchd's host-wide user `PATH`).

## 3. System extensions, DriverKit, and input traps

Inspect every registered extension first:

```sh
systemextensionsctl list
```

- **`[terminated waiting to uninstall on reboot]`:** Stale terminated entry awaiting a clean reboot.
- **`[activated waiting for user]`:** Extension awaiting interactive approval in System Settings → General → Login Items & Extensions → Driver Extensions (or Privacy & Security).
- **`nonRemovableOnlyFromUI`:** A distinct macOS restriction requiring interactive removal in System Settings (with Touch ID / admin auth) followed by a reboot — do not conflate it with `[activated waiting for user]`.
- **`[activated enabled]` with dead virtual HID keyboard:** Follow the vendor's [installation and permissions](https://karabiner-elements.pqrs.org/docs/getting-started/installation/) and [uninstaller](https://karabiner-elements.pqrs.org/docs/manual/operation/uninstall/) troubleshooting guides (and [karabiner.md](karabiner.md)) first. On affected releases (for example, the DriverKit CDHash mismatch reported in [pqrs-org/Karabiner-Elements#4587](https://github.com/pqrs-org/Karabiner-Elements/issues/4587)), an `[activated enabled]` extension can coexist with an unready virtual keyboard. Verify the failing symptoms rather than relying on CDHash log lines alone: check Karabiner EventViewer, inspect the service log for repeating `"virtual_hid_keyboard is not ready"`, and check `ioreg` for a virtual HID keyboard node (not only `IOUserClientCreator`):

```sh
tail -20 /var/log/karabiner/virtual_hid_device_service.log   # want no repeating "virtual_hid_keyboard is not ready"
ioreg -l | rg -i 'Karabiner'                                # want a virtual HID keyboard node, not only IOUserClientCreator
```

  **Safety gate before any deactivation, uninstall, or reboot:** Do not run `deactivate`, uninstall, or reboot as a generic fix. First confirm an independent built-in or wired keyboard and pointer work without remaps (including at the login prompt), confirm local admin and recovery access, verify a backup of `~/.config/karabiner`, and get **explicit operator approval**. Only after those checks — and when vendor troubleshooting plus matching release and symptoms point to a wedged virtual HID extension — run the vendor manager's documented deactivation, reboot, and re-approve:

```sh
sudo "/Applications/.Karabiner-VirtualHIDDevice-Manager.app/Contents/MacOS/Karabiner-VirtualHIDDevice-Manager" deactivate
```

- On a clean pre-migration uninstall, pass the complete safety gate in [karabiner.md](karabiner.md) (independent working keyboard and pointer including at the login prompt, local admin and recovery access, verified `~/.config/karabiner` backup, and explicit operator approval before uninstalling or rebooting). Confirm `systemextensionsctl list` no longer lists the extension after reboot before removing root support and log leftovers positively verified as belonging to the removed installation (for example, `/Library/Application Support/org.pqrs`, `/var/log/karabiner`).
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
- **Cask `--zap` and self-update trap:** Do **not** default to `brew uninstall --cask --zap` before verifying backups and ownership — `--zap` can delete user preferences, application data, and shared updaters. Use `brew info --cask "$CASK"` to check version, installed state, and ownership, noting that it displays only install-phase artifacts (not `zap` actions). To enumerate `zap` and relevant `uninstall` actions, inspect the saved installed cask definition under `$(brew --caskroom)/$CASK/.metadata/` (or verify `brew cat --cask "$CASK"` matches what was installed). Prefer a standard uninstall or vendor uninstaller; reserve `--zap` strictly for an **explicitly approved full purge** after confirming a verified app-settings recovery point and approval for the exact listed purge scope. After an in-app self-update outside Homebrew, even an approved uninstall or `--zap` can leave app or library paths behind; scope any manual deletion strictly to files positively identified as belonging to the removed installation (with explicit admin approval for root paths), and reboot only when required (for example, to clear terminated network extensions) and approved.
- **Route snapshot and diff:** Save a Serve/Funnel or reverse-proxy route snapshot before and after identity changes (for example, `tailscale serve status --json`), diff route-by-route, confirm single-owner public endpoints are published by only one host, check that disabled proxies do not collide with live ports, and test TLS and HTTP from both a VPN peer and off-network where public.
- **Cached hostnames and VPN IPs:** Inspect user LaunchAgents and daemon configs for cached old hostnames or VPN IPs and regenerate them from their owning manager or template. Update remote `authorized_keys` IP filters and host/port registries after an address change.
- **SSH host-key verification:** Verify the destination has its own unique SSH host key (not cloned from the source). Because `ssh-keygen -lf` accepts only one filename per invocation, fingerprint a specific configured public host-key path or loop once per enabled public key over an out-of-band console or verified channel, and match **both key algorithm and fingerprint** before editing peer `known_hosts`:

```sh
for key in /etc/ssh/ssh_host_*_key.pub; do
  [ -r "$key" ] && ssh-keygen -lf "$key"
done
```

  Delete temporary `~/.ssh/*.bak-*` backups only after verified access.
- **SSH client auth and `BatchMode`:** Test fresh non-interactive access with a named variable (not a bare `<host>` placeholder, which triggers shell redirection) and `-S none` so an existing multiplexed `ControlMaster` connection cannot satisfy the probe:

```sh
TARGET_HOST="peer.example"
ssh -S none -o BatchMode=yes -o StrictHostKeyChecking=yes -- "$TARGET_HOST" true
```

  If `BatchMode` fails under a GUI SSH agent, inspect `SSH_AUTH_SOCK`, loaded identities (`ssh-add -L`), and `ssh -vvv` first. Do **not** default to an unencrypted private key; if unattended automation genuinely needs non-agent auth, use only an **explicitly approved, narrowly authorized service key** (restricted in `authorized_keys` and pinned per host in `~/.ssh/config`).

## 5. TCC and privacy verification rule

When an audit tool cannot open the system TCC database, it can emit false `missing` rows for working binaries. Never request manual System Settings clicks on an unreadable-DB audit alone — prove the real consumer instead:

- Resolve the job's actual domain and service target (`system/$LABEL` for a LaunchDaemon, or `gui/$TARGET_UID/$LABEL` with `TARGET_UID="$(id -u "$TARGET_USER")"` for a LaunchAgent) and check `launchctl print "$SERVICE_TARGET"` for recent runs and exit code `0`.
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

- Check Time Machine and attached disks. Treat Time Machine history inheritance as an explicit Migration Assistant choice: if the source Mac remains in use or keeps writing to that backup history, postpone inheritance or configure a separate destination until the source is ready to retire:

```sh
tmutil destinationinfo
ls -la /Volumes
```

- Verify third-party backup tools' destinations, SSH keys, permissions, and completed runs — migrated preferences alone are insufficient.
- Run value-free status checks on any credential-broker backups.
- Audit local repositories for unpushed commits, dirty trees, and leftover worktrees.
- Remove temporary `*-backup-*` staging folders only after acceptance.
