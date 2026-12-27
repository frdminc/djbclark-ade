---
name: kiri
description: >-
  Run local Docker containers (Docker Engine API; any OCI image, but the podman
  CLI does not drive Kiri), Compose stacks, buildx or Forge image builds,
  Rosetta amd64 builds, Kubernetes via single-node k3s (kiri k8s: kubectl,
  Helm, manifests; the machine's only Kubernetes), persistent Ubuntu/systemd
  Linux machines (kiri machine), image CVE scans (kiri scan), and USB
  passthrough via Kiri (libracoder/kiri) on macOS. Enforces bigmac invariants:
  never reset Kiri domain ports off 8180/4432 (Caddy owns 80/443), gate heavy
  builds through bgrun, never run untrusted Dockerfiles, images, or Compose
  stacks against Kiri's shared daemon (route to CI, Tart, or Apple container
  --network none), and never expose kiri share tunnels without explicit
  operator approval.
---

# Local Docker, Compose, Forge builds, k3s, and Ubuntu machines

Canonical source: `skills/kiri/SKILL.md` (linked globally by `bin/skill-everywhere`). Hub router: [`../vm-and-containers/SKILL.md`](../vm-and-containers/SKILL.md).

**Placement.** Running a VM or container is memory-heavy. Use `route_agent.py plan --mem heavy` to prefer bigmac when available. Pass `--os macos` when the runtime requires macOS and follow the runtime's launch rules.

## A. How Kiri is wired on `bigmac`

- **Active default `docker` engine:** `docker` (`~/.kiri/bin/docker`, `context: kiri`, socket `~/.kiri/run/docker.sock`) connects directly to Kiri (`0.3.0+`, `/Applications/Kiri.app`).
- **What Kiri runs: Docker containers through the Docker Engine API, not podman.** The `docker` CLI, `docker compose`, `buildx` and `docker login` all work unchanged, and so do `kiri run|ps|logs|exec|compose|build`, Kiri's own aliases that always target Kiri. Kiri runs any trusted OCI image (rule B.3), amd64 too (via Rosetta), whichever tool built it. The **podman CLI does not drive Kiri**: Kiri serves no libpod API. As of 2026-12-26, the former default remote `hyades-podman` connection is retired. Use `docker` with the `kiri` context for local containers on `bigmac`. To run a podman- or buildah-built image locally, push it to a registry and `docker pull` it, or `podman save` it and `docker load` it into Kiri.
- **Auto-start & idle sleep:** A single tiny Linux VM wakes on demand (~150 ms), launches containers in ~2.5 ms via `clone3`, and sleeps after ~60 s idle (~15 MB daemon RSS, ~15 MiB VM footprint).
- **Host updates:** Managed automatically by `~/ops/site-public-djbclark/roles/site_agents/templates/host-updates.d/50-kiri.sh.j2` (`kiri update --check`); do not pin versions or overwrite Kiri's app bundle manually.

## B. Critical `bigmac` safety rules (non-negotiable)

1. **NEVER run `kiri domains reset` or change domain ports to `80` / `443`!**
   - `com.djbclark.caddy` owns host ports **`80`** and **`443`** on `bigmac` (`~/ops/site-public-djbclark/registry/ports.yml`).
   - Kiri's `*.kiri.local` / `*.kiri.localhost` domain proxy MUST stay on **`8180` (HTTP)** and **`4432` (HTTPS)** in `~/.kiri/domains.json` (`{"http":8180,"https":4432}`). Only repair with `kiri domains set --http 8180 --https 4432` if drifted.
2. **NEVER run `kiri share PORT|CONTAINER` (or `kiri PORT`) without explicit operator approval.**
   - `kiri share` opens an outward public internet tunnel; standing order 1(c) requires operator approval before exposing a local service externally.
3. **Do NOT rely on workload-level `KIRI_HOST_LOOPBACK=off`; isolate untrusted code/Compose outside Kiri's shared daemon:**
   - By default Kiri relays `host.docker.internal` / loopback traffic to the Mac host, and `KIRI_HOST_LOOPBACK=off` only takes effect in the **Kiri daemon's environment at daemon startup** — passing `KIRI_HOST_LOOPBACK=off` to `docker build`/`docker run` or into a container when Kiri is already running does **not** disable host loopback access. Do not restart Kiri's shared daemon mid-session when peers may rely on it.
   - Route **untrusted** Dockerfiles, external PR images, third-party scripts, and third-party Compose projects to **CI**, a disposable **Tart** VM ([`../tart/SKILL.md`](../tart/SKILL.md)), or **Apple `container`** with `--network none` and explicit read-only mounts ([`../apple-container/SKILL.md`](../apple-container/SKILL.md)).
4. **Heavy builds still follow CI-first and `bgrun` rules:**
   - Check CI-first (`load-watch ci decide <dir> local "<why>"`) before heavy local `docker build` / `kiri build` / multi-service Compose runs, and run them through `~/.local/bin/bgrun`.

## C. Health checks and diagnostics

```sh
kiri engine status --json      # state (asleep/running), version, socket, container counts
kiri doctor --json             # verify engine, docker context, 8180/4432 ports, storage, *.kiri.local DNS
kiri storage status            # inspect VM disk usage and reclaimable space
kiri diag logs --errors -n 50  # recent engine/CLI errors
```

If `kiri doctor --json` shows the engine stopped, wake it cleanly with `kiri start` or `kiri engine start` (never delete `~/.kiri/` state unasked).

## D. Common workflows

1. **Trusted Docker & Compose:** standard `docker run`, `docker ps`, `docker compose up -d` work unchanged on the `kiri` context **for trusted repositories**. Third-party Compose YAML is executable configuration (arbitrary host bind mounts and network egress): never run `docker compose up` unchanged on untrusted repos against Kiri's shared daemon — route to CI or a disposable VM, or inspect `docker compose config` first and allow only validated images, no host networking/privileges, and explicit read-only mounts. Always `docker compose down` / `docker rm -f` ephemeral stacks when finished so Kiri returns to idle sleep cleanly.
2. **Faster OCI image builds (`Forge` vs `buildx`):**
   - `docker build` routes to Kiri's configured builder (`~/.kiri/build.json`: `with: kiri`, `auto: true`).
   - `kiri build-with` inspects/switches the default `docker build` backend (`docker` | `kiri` | `status`); `kiri build` / `kiri builder` invokes Kiri's native `Forge` OCI builder; check `kiri builder use forge|buildkit` as needed.
   - Multi-arch builds for x86_64 Linux targets (`--platform linux/amd64`) run automatically via Rosetta inside Kiri's Linux VM (verify heavy cross-compiles in CI first).
3. **Local `*.kiri.local` HTTPS routing (`https://<service>.kiri.local:4432`):**
   - Append `:4432` for HTTPS (or `:8180` for HTTP), e.g. `https://app.kiri.local:4432`, because `80`/`443` belong to Caddy.
4. **Persistent Ubuntu/systemd Linux machines (`kiri machine`):**
   - Need an interactive Linux box with systemd or apt packages across sessions?
   - `kiri machine create <name> --distro ubuntu`, `kiri machine shell <name>`, `kiri machine stop`, `kiri machine delete <name>`, `kiri machine list`. Stop idle machines when done, then release the VM lease.
   - Wait: use [`../apple-container/SKILL.md`](../apple-container/SKILL.md) instead when you need strict per-container VM isolation or `--network none` gates, or [`../tart/SKILL.md`](../tart/SKILL.md) for macOS guests / Orchard.
5. **Single-node k3s cluster (`kiri k8s`):** this is the machine's Kubernetes; see section E.
6. **CVE scanning & USB passthrough:**
   - `kiri scan --json <image>` runs Grype vulnerability checks; `kiri usb list` / `attach` / `detach` passes USB devices into the Linux VM (beta).
7. **Reclaim disk when bloated:** `kiri storage status` then `kiri storage reclaim` (only prune images/volumes owned by finished ephemeral tests; never nuke shared caches blindly).

Lease before starting a Kiri machine or Kubernetes, touch during work, and stop and release when done.
The reaper is a backstop for forgotten VMs. Use `ade-vm-reaper lease acquire --backend kiri-machine --name NAME`
or `ade-vm-reaper lease acquire --backend kiri-k8s --name kiri`. Repeat with `touch` and `release`.
The shared engine manages its own sleep. See the [lease examples](../../docs/vm-reaper.md).

## E. Kubernetes via `kiri k8s` (k3s)

Kiri's built-in single-node k3s is the only Kubernetes on `bigmac` (operator, 2026-12-04: no separate k3s, kind, minikube or k3d install). Which tasks belong here and which go to CI or Tart: [`../vm-and-containers/SKILL.md`](../vm-and-containers/SKILL.md) section D.

1. **One shared cluster, peer check first:** `bigmac` has one Kiri cluster and `kiri k8s status --json` names no owner. Before `kiri k8s stop`, `delete` or any `kiri k8s set …`, read `kiri k8s status --json`, list live agents (`paseo ls -g --json`) and ask any agent that may be using it (`paseo send`, standing order 10). `delete` destroys every peer's workloads and volumes: run it only on the operator's or the using peers' explicit yes.
2. **Lifecycle:** `kiri k8s status [--json]` (2026-12-04: `not created`, k3s `v1.37.1-k3s1`); `kiri k8s start --use` creates or starts the cluster (about 20 s per the upstream README) and makes `kiri` the current kubectl context; when work ends, follow the item-1 peer check, run `kiri k8s stop` once peers are done, and release the cluster lease.
3. **Client:** `kubectl` and `helm` are not installed (only `docker` and `kiri` are in `~/.kiri/bin`); install the Homebrew formulae `kubernetes-cli` / `helm` when needed. Always name the context in scripts and briefs (`kubectl --context kiri`, `helm --kube-context kiri`; Helm has no `--context` flag), because `start --use` rewrites the current context and a peer may have switched it.
4. **Ports (Caddy owns `80`/`443`):** the API server listens on `localhost:6443` by default (moved by `kiri k8s set --port N`). `6443` is claimed in `~/ops/site-public-djbclark/registry/ports.yml` as `kiri-k3s-api` (site-public-djbclark 3eb771e, 2026-12-05; `~/CLAUDE.md` item 34). Moving it with `--port N` needs a new claim there first; that file is outside this repo, so an agent here asks its lead or the operator to make the claim (standing order 11). Kiri's default k3s arguments include `--disable traefik` (Kiri 0.3.0 binary), so no ingress takes `80`/`443` by default. The risk is your own workloads: k3s ServiceLB publishes every LoadBalancer service, and any `hostPort`, on the Mac's `localhost`. Never give one port `80` or `443`. Use ports registered in `ports.yml`.
5. **Needs operator approval (outward exposure, standing order 1(c)):** `kiri k8s set --lan on` (publishes the cluster to the LAN), any `--tls-san` naming a non-loopback host, and any `--k3s-arg` that widens binding or advertising (`--bind-address`, `--advertise-address`, `--node-external-ip`, `--node-ip`). Treat them like `kiri share`.
6. **Settings that recreate the cluster** (`kiri k8s set --version TAG`, `--port N`, `--k3s-arg ARG`, `--clear-k3s-args`): item 1's peer check first, every time.
7. **Load:** the cluster shares the Kiri VM's 2 vCPU / 8 GiB with every `docker` workload. Large Helm installs and load tests go through `load-watch ci decide` + `bgrun`, or to CI (kind).
8. **Local images:** not verified whether k3s inside Kiri sees images built with `docker build` on the `kiri` context. Check with a throwaway `imagePullPolicy: Never` pod before relying on it; otherwise push to a registry.
