---
name: vm-and-containers
description: >-
  Route local and remote VM or container workloads on this machine across Kiri
  (docker, compose, buildx, Forge, Kubernetes via kiri k8s single-node k3s,
  kiri machine), Apple container CLI
  (per-container VM isolation, --network none gates, Linux CLI isolation), Tart
  and Orchard (macOS guests, full systemd/kernel Linux VMs, pristine CoW bases),
  Try Omarchy (GUI Arch/Omarchy Linux aarch64 desktop VM with VirGL acceleration
  and opportunistic local Arch/systemd testing when already running),
  Hyades (hyades-podman for MIT *.sipb.cloud and remote podman), CI runners
  (ci-resources), TerminusKira, and Vercel Sandbox. Covers decision order,
  Kubernetes routing (kubectl, Helm, manifests: Kiri k8s locally, kind in CI,
  never a separate k3s/kind/minikube/k3d install), vmnet bridge ordering,
  Tailscale route repair, port 80/443 Caddy ownership, and bgrun admission.
---

# VM and container runtimes: decision guide and coexistence

Canonical source: `skills/vm-and-containers/SKILL.md` (linked globally by `bin/skill-everywhere`).

**Placement.** Running a VM or container is memory-heavy. Use `route_agent.py plan --mem heavy` to prefer bigmac when available. Pass `--os macos` when the runtime requires macOS and follow the lease and launch rules on the selected host.

Lease local guests before starting them and refresh during work. Stop them and release the lease when done.
The reaper is a backstop for forgotten VMs.
Use `ade-vm-reaper lease acquire --backend podman --name NAME` before `podman machine start` or
`ade-vm-reaper lease acquire --backend lima --name NAME` before `limactl start`. Use `touch` while working. Run `podman machine stop NAME` or `limactl stop NAME` when done, then `release`.
See [VM leases](../../docs/vm-reaper.md) for all backend names.

## A. Decision order (pick the lightest isolation that solves the task)

1. **CI first for heavy builds and full test matrices:** see [`../ci-resources/SKILL.md`](../ci-resources/SKILL.md) and [`../../docs/ci-runners.md`](../../docs/ci-runners.md). Local focused test runs and local container/VM builds must still be gated through `load-watch ci decide <dir> local "<why>"` and `~/.local/bin/bgrun`.
2. **Trusted everyday Docker, Compose, buildx, k3s, and persistent Ubuntu dev boxes -> [`../kiri/SKILL.md`](../kiri/SKILL.md) (`kiri`):**
   - `docker` on `bigmac` already points to **Kiri** (`context: kiri`, `~/.kiri/run/docker.sock`). Kiri runs **Docker containers** (the Docker Engine API: `docker`, Compose, buildx) and any trusted OCI image (`kiri` rule B.3), including podman- or buildah-built ones loaded with `docker pull`/`docker load`. The **podman CLI does not talk to Kiri**: bare `podman` is the remote Hyades connection (item 5).
   - Best when you want fast (~2.5 ms start) Docker/Compose/buildx/`Forge` builds, `amd64` containers via Rosetta, single-node k3s (`kiri k8s`), or a persistent Ubuntu/systemd Linux machine (`kiri machine`). Single tiny sleeping Linux VM (~15 MB idle RSS).
   - **Kubernetes on `bigmac` is Kiri's built-in k3s** (`kiri k8s`); see section D before installing anything Kubernetes-shaped.
3. **Per-container hardware VM boundary, `--network none` offline gates, or isolated Linux CLIs -> [`../apple-container/SKILL.md`](../apple-container/SKILL.md) (`apple-container`):**
   - Each container runs inside its own `Virtualization.framework` microVM (`container` CLI).
   - Best for root-user offline Linux build/test gates (CFEngine pattern), isolating untrusted builds with `--network none`, or isolating a Linux arm64 CLI with its own host-mounted home dir.
4. **macOS guests or full Linux VMs with custom kernels, systemd PID 1, or Orchard scheduling -> [`../tart/SKILL.md`](../tart/SKILL.md) (`tart`):**
   - Full `Virtualization.framework` VMs (`tart` + loopback TLS Orchard).
   - Required for macOS VMs (`macos-golden-gate-base` CoW clones, `state1-golden`) since Apple Silicon has no nested virt for CI macOS VMs, or Linux VMs needing a full OS boot or isolated untrusted runs.
5. **Interactive Arch/Omarchy Linux GUI desktop, or opportunistic local `linux/aarch64` + `systemd` + `pacman` testing when already running -> [`../try-omarchy/SKILL.md`](../try-omarchy/SKILL.md) (`try-omarchy`):**
   - `/Applications/Try Omarchy.app` (`omacom/try-omarchy`, QEMU + Apple Hypervisor Framework + VirGL OpenGL acceleration) running stock `aarch64` Omarchy (Arch Linux + `systemd` PID 1 + `pacman` + Hyprland).
   - **Opportunistic testing rule:** probe read-only with `~/src/djbclark-ade/bin/ade-try-omarchy-status --json` first; **never auto-launch `Try Omarchy.app` unasked**. When down, fall back cleanly to CI, `kiri`, `apple-container`, or `tart`.
   - **Trusted code only:** shares clipboard, optional Mac folder, Touch ID, and `10.0.2.2` host access — never run untrusted PRs or third-party scripts here.
6. **MIT SIPB `*.sipb.cloud` hosting, `forgejo.mit.edu` OCI pushes, or short remote x86_64 `podman` jobs -> `hyades-podman` (compatibility alias `hyades-docker`):**
   - Canonical skill in `~/src/sipb-agent-skills/skills/hyades-podman/SKILL.md`.
   - **Critical trap on `bigmac`:** bare `podman run` / `podman build` uses default remote connection `hyades-podman` (`ssh://root@hyades.mit.edu:47301`), NOT a local VM! Never create extra `podman machine` instances or install `podman-desktop` (only `podman-machine-default` exists for `barnowl` via `podman machine ssh 'podman ...'`).
7. **Specialized task sandboxes:**
   - **Harbor 0.2.0 agent evaluations in Apple `container`:** see `~/ops/site-public-djbclark/skills/terminus-kira/SKILL.md` (`terminus-kira`).
   - **Ephemeral cloud headless Chrome microVMs:** see `~/src/chrome-use/skill-data/vercel-sandbox/SKILL.md` (`vercel-sandbox`).

## B. Quick comparison

| Runtime | Kernel / Isolation | Startup | Default CLI / Context | Best for | Key gotcha |
|---|---|---|---|---|---|
| `kiri` | Shared tiny Linux VM (`vsock` + `clone3` namespaces) | ~2.5 ms container (150 ms VM wake) | `docker` (`kiri`), `kiri` | Compose, `buildx` / `Forge`, k3s, `kiri machine`, `amd64` Rosetta | **Never** `kiri domains reset` (Caddy owns `80`/`443`); shared daemon relays loopback (`KIRI_HOST_LOOPBACK=off` is daemon-env only — route untrusted code/Compose to CI, `apple-container --network none`, or `tart`) |
| `apple-container` | One microVM per container (`Virtualization.framework`) | ~0.7–0.9 s | `container` | Offline `--network none` root gates, isolated Linux CLIs | XPC errors can exit `0` (`bgrun` wraps with `bgrun-container-guard`); Tailscale breaks `.64.0/24` |
| `tart` | Full macOS or Linux VM (`Virtualization.framework`) | ~6–9 s (`ssh`) | `tart`, `orchard` | macOS VMs (`state1-vm`), full systemd/kernel Linux VMs | **Never** boot `macos-golden-gate-base` directly; max 2 concurrent macOS VMs; start `container` before `tart` |
| `try-omarchy` | Full `aarch64` Arch/Omarchy Linux VM (QEMU + HVF + VirGL) | User-launched GUI (probe via `ade-try-omarchy-status`) | `Try Omarchy.app`, `ssh omarchy` (`127.0.0.1:2222`) | GUI Linux desktop (Hyprland), opportunistic local Arch `aarch64`/`systemd`/`pacman` testing when already up | **Never** auto-launch unasked; trusted code only (host clipboard/folder/Touch ID/`10.0.2.2`); non-destructive tests only; default NAT avoids `bridge100` |
| `hyades-podman` | Remote `libkrun` + rootless `podman` on MIT Hyades (`x86_64`) | Remote SSH / Forgejo CI | `podman` (`hyades-podman`), `crane`, `hyades` | `*.sipb.cloud` services, `forgejo.mit.edu` images | Bare `podman` runs remotely on Hyades (6 GB storage cap, no Mac bind mounts) |
| `kiri k8s` (k3s) | Single-node k3s inside Kiri's shared VM | ~20 s cluster start (upstream README) | `kubectl --context kiri`, `kiri k8s` | Manifests, Helm charts, operators/CRDs, controller dev | Shares the 2 vCPU / 8 GiB Kiri VM with `docker`; LoadBalancer services publish on `localhost` (Caddy owns `80`/`443`, section D) |

## C. Host coexistence and network invariants (`bigmac`)

1. **Port `80` / `443` belong to `com.djbclark.caddy` (`~/ops/site-public-djbclark/registry/ports.yml`):**
   - Caddy owns `80` and `443` for Tailscale TLS (`bigmac.*.ts.net`).
   - Kiri's container domain router (`*.kiri.local`) uses **`8180` (HTTP)** and **`4432` (HTTPS)** (`~/.kiri/domains.json`). **Never run `kiri domains reset`** (that reverts Kiri back to `80`/`443` and breaks Caddy).
2. **`apple-container` + `tart` `vmnet` bridge collision:**
   - Apple `container` uses `192.168.64.0/24`; Tart uses `192.168.65.0/24`.
   - Starting an Apple `container` **while a Tart VM is already running** destroys Tart's `bridge100` (`192.168.65.1`) and breaks networking for both! Stop Tart VMs first (`tart list`), or if both must run concurrently, start `container` first (`bridge100` -> `.64.1`) and `tart` second (`bridge101` -> `.65.1`).
   - Kiri uses `vsock` + UNIX socket (`~/.kiri/run/docker.sock`) by default (and `--shared-nat` is inspected with `kiri vm status`), so Kiri normally avoids `vmnet` bridge collisions.
   - Try Omarchy uses QEMU user-mode NAT (`10.0.2.2` host) by default, which also avoids `vmnet` `bridge100` collisions; optional Bridged mode allows only one bridged VM at a time and disables `127.0.0.1` port forwards.
3. **Tailscale exit-node + local LAN clash (`tailscale#22119`):**
   - About 4 s after starting a networked Apple `container` or Tart VM, Tailscale can hijack `192.168.64.0/24` or `192.168.65.0/24` via `192.168.68.1 (en0)` (DNS resolves, TCP hangs).
   - Use `--network none` when offline works; otherwise repair routes via `~/src/cfengine-all/linuxgate/fix-route.sh` (`container`) or `~/.orchard/fix-vmnet-route.sh` (`tart`).
4. **Never run `--help` on live-service CLIs (`hyades`, `forgejo-api`, `tea-forgejo`):** global rule — read their skill files (`hyades-podman`, `forgejo`) instead.

## D. Kubernetes routing (operator ruling 2026-12-04: Kubernetes comes through Kiri)

Kiri already ships k3s (`kiri k8s`, k3s `v1.37.1-k3s1` per `kiri k8s status` on 2026-12-04). **Never install a second Kubernetes on `bigmac`**: no standalone k3s, kind, minikube, k3d, Colima, OrbStack or Docker Desktop. Every Kubernetes-shaped task picks a row below.

1. **No Kubernetes API needed -> plain `docker` / `docker compose` on Kiri.** A Compose stack, a one-off container or an image build does not need a cluster; a k3s control plane only adds load to the shared VM (the [k3s requirements](https://docs.k3s.io/installation/requirements) size a server at 2 cores / 2 GB minimum, a sizing floor rather than measured use).
2. **Needs the Kubernetes API locally, trusted code -> `kiri k8s` (default).** Use it for `kubectl apply` of manifests, Helm charts, kustomize overlays, operators/CRDs and controller development, and for testing a project's own deploy path. Procedure and traps: [`../kiri/SKILL.md`](../kiri/SKILL.md) section E. It is single node only and shares the Kiri VM (2 vCPU / 8 GiB, `kiri engine status --json` on 2026-12-04) with every `docker` workload, so follow the Kiri skill’s peer check before stopping it with `kiri k8s stop`, then release its lease.
3. **Version matrices, multi-node, conformance, CNI/NetworkPolicy behaviour beyond k3s defaults, or anything CI must gate -> CI with kind.** kind is the standard CI cluster (`helm/kind-action` on GitHub Actions); it is CI-only here, never installed on the Mac. Heavy cluster tests follow item A.1 (CI first).
4. **Multi-node or HA k3s experiments, or a cluster that must survive a Kiri restart -> a disposable Tart Linux VM ([`../tart/SKILL.md`](../tart/SKILL.md)) running upstream k3s inside the guest.** That is a guest install, not a `bigmac` install, and it follows Tart's bridge-ordering rules (section C.2).
5. **Untrusted manifests, Helm charts or operators (outside PRs, third-party charts with hooks or privileged pods) -> CI or a disposable Tart VM, never `kiri k8s`.** The cluster lives in Kiri's shared VM, which relays host loopback (see the `kiri` skill, rule B.3), so the same rule as for untrusted Compose applies.
6. **Not Kubernetes targets:** `apple-container` (one microVM per container, no orchestration), `try-omarchy` (interactive desktop VM, not a cluster host), and `hyades-podman` (remote rootless podman for `*.sipb.cloud`; its skill documents no Kubernetes service). Podman's `podman kube play` reads Pod YAML but is not a cluster, so do not use it to stand in for `kubectl` testing.
7. **`kubectl` / `helm` are not installed** (checked 2026-12-04: Kiri bundles only `docker` and `kiri` in `~/.kiri/bin`). When a task needs them, install the Homebrew formulae `kubernetes-cli` / `helm` (unpinned, per `~/CLAUDE.md` item 5) and name the context explicitly: `kubectl --context kiri`, `helm --kube-context kiri` (Helm has no `--context` flag).
