---
name: try-omarchy
description: >-
  Use Try Omarchy (omacom/try-omarchy, /Applications/Try Omarchy.app) on Apple
  Silicon macOS as a GUI Arch/Omarchy Linux VM (aarch64, systemd PID 1, pacman,
  Hyprland with VirGL GPU acceleration) and as an opportunistic local Linux
  aarch64/systemd test target when it is already running. Enforces non-intrusive
  readiness probing (bin/ade-try-omarchy-status; never auto-launch the GUI app
  unasked), trusted-code-only isolation, and non-destructive guest test habits.
---

# Try Omarchy: GUI Arch/Omarchy Linux VM & Opportunistic Test Target

Canonical source: `skills/try-omarchy/SKILL.md` (linked globally by `bin/skill-everywhere`). Hub router: [`../vm-and-containers/SKILL.md`](../vm-and-containers/SKILL.md).

**Placement.** Running a VM or container is memory-heavy. Use `route_agent.py plan --mem heavy` to prefer bigmac when available. Pass `--os macos` when the runtime requires macOS and follow the runtime's launch rules.

## A. What Try Omarchy is (verified 2026-12-06)

- **App:** `/Applications/Try Omarchy.app` (`omacom/try-omarchy`, `dev.tryomarchy.native`, Apple Silicon macOS 15+).
- **Guest OS:** stock `aarch64` **Omarchy Linux** (Arch Linux + `systemd` PID 1 + `pacman` + Limine UKI + Snapper Btrfs snapshots + Hyprland Wayland compositor) plus the `try-omarchy` Mac-integration package.
- **Runtime:** bundled QEMU + Apple Hypervisor Framework (`hvf`) + VirGL OpenGL acceleration (Cocoa window, Retina scaling, clipboard, audio, camera, optional Touch ID and shared Mac folder).
- **Networking:** user-mode NAT by default (guest reaches the Mac at `10.0.2.2`; Mac reaches guest services via explicit loopback port forwards on `127.0.0.1`). Bridged networking is opt-in and disables port forwards.

## B. When to use Try Omarchy (vs CI, Kiri, Apple `container`, Tart)

1. **Interactive Linux GUI / desktop work on `bigmac`:** Pick **Try Omarchy** when you want an Arch/Hyprland Linux desktop with hardware-accelerated graphics and native Mac ergonomics (beats Tart `llvmpipe` and manual UTM VirGL setup for Omarchy).
2. **Opportunistic local `linux/aarch64` + `systemd` + `pacman` testing (only when already up):**
   - Check readiness first with `~/src/djbclark-ade/bin/ade-try-omarchy-status --json` (or `--ssh-check`).
   - **Never auto-launch `Try Omarchy.app` unasked** just to run a test — it opens a desktop GUI window and downloads/resumes a multi-GB VM.
   - If the probe exits `1` (stopped, not installed, or SSH port forward not enabled), **fall back cleanly** to GitHub CI (`ubuntu-24.04-arm` / `ubuntu-latest`), [`../kiri/SKILL.md`](../kiri/SKILL.md), [`../apple-container/SKILL.md`](../apple-container/SKILL.md), or [`../tart/SKILL.md`](../tart/SKILL.md). A stopped Try Omarchy VM is never a test failure.
3. **Never use Try Omarchy for untrusted code:** Because it bridges host clipboard, optional shared folders, Touch ID, and `10.0.2.2` host access, route untrusted PRs, third-party Dockerfiles/Compose stacks, and external builds to **CI**, **`apple-container --network none`**, or a disposable **`tart`** VM.

For a dedicated session, use `ade-vm-reaper lease acquire --backend try-omarchy --name "Try Omarchy"` before opening
the app and touch during use. Shut down the guest through the app when done, then repeat with `release`.
Load-watch reports overdue guests as a backstop. See [VM leases](../../docs/vm-reaper.md).

## C. One-time setup for opportunistic SSH testing

1. Open `/Applications/Try Omarchy.app`, finish Omarchy's first-boot setup (downloads the ~3 GB `aarch64` edge image on first launch).
2. In the launcher's **Network → Port Forwarding** pane, click **Add SSH** and save (forwards Mac `127.0.0.1:2222` → guest `:22`).
3. Install an SSH key and optional alias in `~/.ssh/config`:
   ```sh
   ssh-copy-id -p 2222 <user>@127.0.0.1
   ```
   ```sshconfig
   Host omarchy
     HostName 127.0.0.1
     Port 2222
     User <user>
   ```
   *(A recreated VM generates a new host key; clear stale entries with `ssh-keygen -R '[127.0.0.1]:2222'`.)*
4. Claim host port `2222` in `~/ops/site-public-djbclark/registry/ports.yml` (cross-repo edit: ask the operator first per standing order 11).

## D. Opportunistic probe & non-destructive testing rules

```sh
# Read-only check: exit 0 only when the Try Omarchy QEMU VM is running AND 127.0.0.1:2222 accepts TCP
~/src/djbclark-ade/bin/ade-try-omarchy-status --json

# Also verify non-interactive key-based SSH (StrictHostKeyChecking=yes, BatchMode=yes, 2 s timeout)
~/src/djbclark-ade/bin/ade-try-omarchy-status --ssh-check --ssh-target omarchy --json
```

When running opportunistic tests inside a running Try Omarchy VM:

1. **Treat it as the operator's live desktop VM, not a throwaway container.** Never edit `~/.config`, Hyprland/Omarchy dotfiles, or install/remove system `pacman` packages unless the operator explicitly asked.
2. **Prefer read-only / dry-run and isolated temp dirs:** run checks under `/tmp/ade-test-*` (and clean up afterward), e.g., `ade-install plan`, `ade-install doctor`, `ade-sched list` / `ade-sched --dry-run install <plist>`, or `tendcf` dry-run checks (`cf-agent -n` — tracked in `frdminc/tendcf#166`).
3. **Avoid the shared Mac folder for heavy builds or memory-mapped DBs:** clone or stage test trees inside the guest's virtual disk (`/tmp`), not on the shared folder.
4. **Heavy builds still follow CI-first and `bgrun`:** record `load-watch ci decide <dir> local "<why>"` before heavy local VM test runs.

## E. Host coexistence on `bigmac`

1. **No `bridge100` collision in default NAT mode:** Try Omarchy's default QEMU user-mode NAT (`10.0.2.2`) does **not** create a `vmnet` bridge, so it avoids the Apple `container` ↔ Tart `bridge100` collision ([`../vm-and-containers/SKILL.md`](../vm-and-containers/SKILL.md) section C.2).
2. **Bridged mode caveat:** Only one bridged VM can run at a time, and enabling Bridged mode disables `127.0.0.1` port forwards (probe or SSH must then target the VM's LAN IP and guest SSH port, e.g. `--host <ip> --port 22 --allow-non-loopback`; keep `2222` for the NAT forward).
3. **Settings files:** Stored under `~/Library/Application Support/Try Omarchy/storage-location.json` and `<vm-folder>/settings.json` (`0600`). Agents may inspect them read-only via `bin/ade-try-omarchy-status`; never mutate them by hand while the app or VM is running.
4. **Nested virtualization:** Opt-in (`OMARCHY_QEMU_GPU_NESTED_VIRT=1`, exposes `/dev/kvm` on macOS 26+ / M3+); off by default.
