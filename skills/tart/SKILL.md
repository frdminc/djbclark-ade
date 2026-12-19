---
name: tart
description: >-
  Run full macOS or Linux VMs with Cirrus Labs Tart and local Orchard on macOS
  Apple Silicon. Enforces golden-image APFS CoW cloning (TART_NO_AUTO_PRUNE=1),
  per-VM Ed25519 SSH key pinning and detached-command hang avoidance, virtiofs
  mounts, Apple's 2-concurrent-macOS-VM cap, authenticated TLS loopback Orchard,
  bridge100 coexistence ordering against Apple container, Tailscale vmnet route
  repair, persistent-terminal 30+ GB pulls, and bgrun/load-watch XPC accounting.
---

# Full macOS and Linux VMs on Apple Silicon (Orchard & CoW clones)

Canonical source: `skills/tart/SKILL.md` (linked globally by `bin/skill-everywhere`). Hub router: [`../vm-and-containers/SKILL.md`](../vm-and-containers/SKILL.md).

**Placement.** Running a VM or container is memory-heavy. Use `route_agent.py plan --mem heavy` to prefer bigmac when available. Pass `--os macos` when the runtime requires macOS and follow the runtime's launch rules.

## A. When to use Tart (vs `kiri` or `apple-container`)

- **macOS guests** (app/daemon/installer testing, `tendcf` `state1-vm` checks): macOS CI runners have no Apple-Silicon nested virt, so CI-first cannot replace a local macOS Tart VM.
- **Full Linux VMs** needing a separate kernel, full systemd boot, or Orchard runner scheduling when [`../kiri/SKILL.md`](../kiri/SKILL.md) (`kiri machine`) or [`../apple-container/SKILL.md`](../apple-container/SKILL.md) cannot cover it.

## B. Critical base/golden rules

1. **Pristine macOS OCI base (`macos-golden-gate-base`):**
   - Check `tart list` before any pull. `bigmac` keeps **one** pristine 38 GB macOS base cached: `ghcr.io/cirruslabs/macos-golden-gate-base:latest` (plus project goldens such as `state1-golden`).
   - **Never boot or mutate a base/golden VM directly!** Clone with `TART_NO_AUTO_PRUNE=1` to protect the cached base. Lease the guest while working, then stop and delete the job's ephemeral clone and release its lease. The reaper is a backstop for forgotten VMs.
     ```sh
     VM_NAME="my-work-vm-$(date +%s)-$$"
     VM_LEASE_OWNER="${PASEO_AGENT_ID:-local}-$$"
     VM_CLONED=no
     ade-vm-reaper lease acquire --backend tart --name "$VM_NAME" --owner "$VM_LEASE_OWNER" || exit
     cleanup_vm() {
       if [ "$VM_CLONED" = yes ]; then
         tart stop "$VM_NAME" || true
         tart delete "$VM_NAME" || true
       fi
       for release_attempt in 1 2 3; do
         ade-vm-reaper lease release --backend tart --name "$VM_NAME" --owner "$VM_LEASE_OWNER" && return 0
         [ "$release_attempt" = 3 ] || sleep 2
       done
       return 1
     }
     trap cleanup_vm EXIT
     TART_NO_AUTO_PRUNE=1 tart clone ghcr.io/cirruslabs/macos-golden-gate-base:latest "$VM_NAME" || exit
     VM_CLONED=yes
     # During long work, refresh before the grace elapses:
     # ade-vm-reaper lease touch --backend tart --name "$VM_NAME" --owner "$VM_LEASE_OWNER"
     ```
   - Do not reuse another project's derived golden (for example `state1-golden`) as a generic scratch base — build derived goldens in `<name>.building` and promote atomically (see `~/src/tendcf/deploy/darwin/state1-vm/README.md`).
2. **Apple's 2-macOS-VM limit:**
   - Apple `Virtualization.framework` allows **at most 2 concurrent running macOS VMs** per Apple Silicon host (`tart list` shows `running` state). Check `tart list` before booting a macOS guest! Linux VMs do not count against the 2-macOS-VM cap.
3. **30+ GB image pulls belong in a persistent terminal or detached `bgrun` job:**
   - `tart pull` takes ~30+ GB (~2–10 MB/s). Never run it as a short-timeout foreground/subshell tool call that kills the process mid-pull and discards partial downloads; use Paseo `create_terminal` or detached `bgrun`.

## C. Headless boot, SSH, `virtiofs` mounts, and `bgrun`

```sh
tart set "$VM_NAME" --cpu 4 --memory 8192
tart run --no-graphics --dir=src:/abs/host/path:ro "$VM_NAME" &
VM_PID=$!
IP="$(tart ip --wait 60 "$VM_NAME")"
```

1. **Pin per-VM SSH host/client keys for automation** (pattern from `~/src/tendcf/deploy/darwin/state1-vm/`): use `-o StrictHostKeyChecking=yes -o UserKnownHostsFile=<state_dir>/known_hosts -o IdentitiesOnly=yes` rather than disabling host verification or echoing passwords.
2. **Avoid the SSH background-daemon hang:** any background command started inside a guest via `ssh` that keeps stdout/stderr connected to the pty/pipe hangs `ssh` even after the main script exits! Pass `ssh -n` and detach background helpers inside the guest (`</dev/null >/tmp/bg.log 2>&1 &`).
3. **`virtiofs` mount inside the guest (`--dir=name:/abs/path[:ro]`):**
   - **macOS guest:** `sudo mount -t virtiofs com.apple.virtio-fs.automount /mnt/shared` (files appear under `/mnt/shared/<name>`).
   - **Linux guest:** `sudo mount -t virtiofs com.apple.virtio-fs.automount /mnt/shared && sudo mount --bind /mnt/shared/<name> /<name>` (or mount `<name>` directly where supported).
4. **Load accounting:** Run VM workloads via `~/.local/bin/bgrun` after recording `load-watch ci decide <dir> local "<why>"`. `load-watch` rolls `com.apple.Virtualization.VirtualMachine` XPC helper PIDs into the launching `tart run` / `bgrun` process tree.

5. **macOS guest rehearsals (installer/upgrade/rollback across reboots)** — learned 2026-12-13 rehearsing `sudo-secretspec` .5 → .16 → .5 (`secretspec` skill, `references/broker.md`):
   - Stock `macos-golden-gate-base` ships `/private/etc/sudoers.d/admin-nopasswd` at mode 0640; `chmod 0440` it before anything checks `visudo -c`.
   - Guest `/private/tmp` is cleared at boot. Keep state that must survive a reboot or a cold clone in `/Users/Shared`.
   - `--dir=name:path` appears in a macOS guest at `/Volumes/My Shared Files/<name>`; quote the space. Homebrew 7 reads a local bottle path as a tap name unless `HOMEBREW_DEVELOPER=1`, and `tart exec -t` gives it a TTY, so set `HOMEBREW_NO_ASK=1` (an upgrade that adds a dependency otherwise waits at `[y/n]` until your timeout).
   - `tart exec` can hang while the guest agent starts; give each readiness probe a timeout and treat a timeout as not ready.
   - Launch the driver detached on the host (`nohup … > log 2>&1 </dev/null &`) and wait on the log. A driver killed with its launching session runs its cleanup `trap`.

## D. Orchard & `vmnet` / Tailscale coexistence on `bigmac`

1. **Authenticated TLS loopback Orchard only:** `com.djbclark.orchard-dev` runs via `~/.orchard/orchard-launch.py` on `https://127.0.0.1:6120` with a random 32-char bootstrap token and pinned controller cert (`~/.orchard/orchard.yml`, details in `~/ops/site-public-djbclark/roles/tart_route/README.md`).
   - **NEVER run raw `orchard dev`** (listens unauthenticated on `*:6120` — local/network RCE risk via `hostDir` mounts).
   - **NEVER pass `--net-softnet`** (requires rootless-unsafe passwordless sudo on Homebrew `softnet`; Tart uses default `vmnet` shared NAT `192.168.65.0/24`).
2. **Coexistence order with Apple `container` CLI:**
   - Check `container system status` and `container ls` first! Starting an Apple `container` **while a Tart VM is running** tears down Tart's `bridge100` (`192.168.65.1`) and drops network on both. If both must run together, start `container` first (`bridge100` `.64.1`), then `tart` (`bridge101` `.65.1`).
3. **Tailscale exit-node route repair (`tailscale#22119`):**
   - If the guest has no outbound network / SSH to `192.168.65.x` stalls while Tailscale's exit node is enabled, run `~/.orchard/fix-vmnet-route.sh` (backed by `/etc/sudoers.d/tart-route`; `orchard-launch.py` also sweeps this every 15 s).
