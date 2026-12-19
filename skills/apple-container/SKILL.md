---
name: apple-container
description: >-
  Run lightweight VM-per-container Linux workloads on macOS via Apple's
  `container` CLI (`/opt/homebrew/bin/container`). Enforces apiserver startup,
  `bgrun-container-guard` detection of silent exit-0 XPC failures, `--network none`
  offline root gates, Tailscale `192.168.64.0/24` `fix-route.sh` repair,
  native `linux/arm64` builds, isolated Linux-CLI debugging, and bridge100
  coexistence ordering against Tart VMs.
---

# Per-container Linux microVMs on macOS (`container` CLI)

Canonical source: `skills/apple-container/SKILL.md` (linked globally by `bin/skill-everywhere`). Hub router: [`../vm-and-containers/SKILL.md`](../vm-and-containers/SKILL.md).

**Placement.** Running a VM or container is memory-heavy. Use `route_agent.py plan --mem heavy` to prefer bigmac when available. Pass `--os macos` when the runtime requires macOS and follow the runtime's launch rules.

## A. When to pick Apple `container` (vs `kiri` or `tart`)

- You need **hardware VM isolation per container** (`Virtualization.framework` microVM with real root inside PID 1, clean teardown on exit, zero shared kernel state).
- You are running an **offline `--network none` root acceptance/build gate** (such as CFEngine's `~/src/cfengine-all` gate, ~0.8 s startup vs ~8 s in Tart).
- You need to run or debug a **Linux `arm64` build of a CLI binary** isolated from macOS state while sharing the Mac's egress IP and hardware.
- Otherwise (Compose stacks, shared layers across fast rebuilds, k3s, Rosetta `amd64`, persistent Ubuntu/systemd boxes), prefer [`../kiri/SKILL.md`](../kiri/SKILL.md).

## B. Apiserver lifecycle & Tart coexistence rule

```sh
container system status    # must report "status running"
```

1. **Start if stopped:** If `container system status` says the apiserver is stopped or unregistered, run `container system start`. (Historical note: a stale Homebrew launchd plist without `--disable-kernel-install` triggers login loops per `apple/container#2489`; `brew services restart container` refreshes the plist when needed.)
2. **Never start while a Tart VM is already running unless `container` came up first:** Check `tart list` first! Starting a `container` while a Tart VM owns `bridge100` (`192.168.65.1`) destroys Tart's bridge and kills both networks. Start `container` before `tart` if both must coexist ([`../tart/SKILL.md`](../tart/SKILL.md)).

Lease before startup and refresh during work. Clean up job containers and release the leases when done.
The reaper is a backstop for forgotten VMs.
Use `ade-vm-reaper lease acquire --backend container-system --name apiserver` before `container system start`,
and `ade-vm-reaper lease acquire --backend container --name NAME` before starting each named container or builder
(use the `--name` you pass to `container run`, or the builder name). Touch long-lived leases and repeat
each command with `release` after cleanup. If you brought up the apiserver for the job, use `container system stop`
once the other containers and users have finished.
See the [lease examples](../../docs/vm-reaper.md).

## C. Silent exit-0 XPC trap (`bgrun-container-guard`)

- **Critical failure mode:** When `container-apiserver` drops XPC mid-command, `container run` can print `Error: interrupted: "XPC connection error: Connection invalid"` on stderr and **still exit `0`**!
- **Always run builds/tests through `~/.local/bin/bgrun`** (after `load-watch ci decide <dir> local "<why>"`). `bgrun` automatically executes commands starting with `container ...` through `~/ops/site-public-djbclark/bin/bgrun-container-guard`, which converts hidden XPC errors into exit `70`.
- Still verify fresh timestamps/outputs on expected artifacts (for example `linuxgate/out/<sha>/progress.log`), not exit status alone!

## D. Resource sizing, builds, and Tailscale route repair

1. **CPU sizing quirk (`-c` / `-m`):** Apple `container` allocates ~`N+1` guest vCPUs when passed `-c N` (while cgroup quota limits usage to `N`); size conservatively (`-c 3 -m 6G`) and keep concurrent heavy runs serialized via `bgrun`.
2. **Building images locally:** Start the BuildKit builder first (`container builder start`) and pass `--platform linux/arm64` on `container build` / `container image pull` on Apple Silicon (check `docs/ci-runners.md` — heavy multi-arch builds belong in CI first).
3. **Tailscale `192.168.64.0/24` clash (`tailscale#22119`):**
   - Offline gates pass `--network none` and are immune.
   - For networked containers (`apt-get update`, fetches), ~4 s after container startup Tailscale's exit node ("Allow local network access") can hijack `192.168.64.0/24` via `en0` (`192.168.68.1`), leaving DNS working while TCP hangs. Wait ~5 s and run:
     ```sh
     ~/src/cfengine-all/linuxgate/fix-route.sh
     ```
     (Backed by `/etc/sudoers.d/container-route`; details in `~/ops/site-public-djbclark/roles/container_route/README.md`.)

## E. Recipe: isolating a Linux CLI tool (preserving separate state)

```sh
container image pull --platform linux/arm64 docker.io/library/ubuntu:24.04
mkdir -p "$HOME/.local/state/<tool>-linux-home"
container run -d --name <tool>-linux \
  -v "$HOME/.local/state/<tool>-linux-home:/root" \
  -v "/abs/path/to/repo:/work" -w /work \
  docker.io/library/ubuntu:24.04 sleep infinity
```

- Pass required environment variables explicitly via `container exec -e KEY=VAL ...`; host shell environment is not inherited automatically.
- For interactive browser/OAuth logins inside the container, launch `container exec -it -w /root <tool>-linux <cmd>` inside a Paseo terminal (`create_terminal`). Clean up temporary containers with `container rm -f <tool>-linux` once done, then release the lease.
