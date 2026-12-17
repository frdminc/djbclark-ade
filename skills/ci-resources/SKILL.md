---
name: ci-resources
description: >-
  Pick and operate CI runners on this machine and remotely: GitHub Actions,
  WarpBuild for private CI and public fallback, and how to confirm that a job
  executed. For local VMs and containers (Kiri,
  Apple container, Tart, Orchard, Try Omarchy, or remote Hyades podman), route to
  vm-and-containers; for load/slot admission rules themselves, use watch.
---

# Pick and verify a CI runner

Canonical source: `skills/ci-resources/SKILL.md` (linked globally by `bin/skill-everywhere`). For choosing or operating local VMs and containers (**Kiri**, **Apple `container`**, **Tart/Orchard**, **Try Omarchy**, and **remote `hyades-podman`**), load [`../vm-and-containers/SKILL.md`](../vm-and-containers/SKILL.md) and the runtime-specific skill below.

## Pick first (CI-first rule)

Heavy builds and full test suites run on CI first (`load-watch ci decide <dir> remote|local`), while every PR still requires a focused local changed-file test pass gated through `~/.local/bin/bgrun`. CI is an extra gate, never a substitute for the focused local check. On a Linux host without `sudo-ask` (`vps-hub`) an undecided directory is implicit `ci` (`load-watch ci status DIR`; `docs/context-hygiene.md`): no `ci decide` is needed, and `local` cannot be recorded there.

| Need | Pick | Why & reference |
| --- | --- | --- |
| macOS arm64 CI (bottle, desktop) | Private org repo: WarpBuild `warp-macos-26-arm64-6x`. Public repo: GitHub `macos-26`, with WarpBuild fallback on outage or 3 vCPU/7 GB OOM | Use versioned labels and verify the runner started |
| Linux x64 CI (general) | Private org repo: WarpBuild `warp-ubuntu-2404-x64-4x`. Public repo: GitHub `ubuntu-latest`, with WarpBuild fallback on runner failure | Free public runner by default |
| MIT / SIPB container builds and `*.sipb.cloud` deploys | Private recovered repos: plan builds on WarpBuild and verify registry and deployment access separately | `forgejo.mit.edu/djbclark/*` is treated as lost as of 2026-12-14. Recovery uses local history and private `frdminc` repositories. The `SIPB/*` upstreams on `forgejo.mit.edu` remain public |
| Local Linux Docker, Compose, `buildx`, `Forge`, k3s, `kiri machine` | [`../kiri/SKILL.md`](../kiri/SKILL.md) (`kiri`, default `docker` context on `bigmac`) | Fast shared microVM (~2.5 ms start; keeps `8180`/`4432` off Caddy `80`/`443`) |
| Offline root Linux gate (`~/src/cfengine-all`), per-container VM isolation | [`../apple-container/SKILL.md`](../apple-container/SKILL.md) (`container --network none`) | Hardware microVM per container; `bgrun` wraps with `bgrun-container-guard` |
| macOS VMs (`state1-vm`) or full kernel/systemd Linux VMs | [`../tart/SKILL.md`](../tart/SKILL.md) (`tart` + loopback TLS Orchard) | Apple Silicon has no nested virt for CI macOS VMs |
| GUI Arch/Omarchy Linux desktop, or opportunistic local `linux/aarch64` + `systemd` + `pacman` checks (when already up) | [`../try-omarchy/SKILL.md`](../try-omarchy/SKILL.md) (`Try Omarchy.app`, probe with `bin/ade-try-omarchy-status`) | VirGL GPU acceleration; probe read-only and never auto-launch unasked; trusted code only |

Use WarpBuild only for read-only jobs without secrets or protected environments. Estimate direct workflow spend against the USD 10/month organization target and set job timeouts, concurrency and runner-group access before enabling jobs. The automated fallback dispatcher applies the USD 2/job and USD 10/month caps in [`config/ci-capacity.toml`](../../config/ci-capacity.toml), along with its approval checks.

## Confirm a run really executed

1. **GitHub Actions.** Check both `status` and `conclusion` (`gh-pr-wait` / `bin/gh_pr_infra.py` treats `infra_not_acquired` separately from test failures and falls back cleanly via `config/ci-capacity.toml` / `bin/ci-capacity-fallback`).
2. **Local `bgrun` + Apple `container`:** An exit `0` alone does not prove `container run` executed when XPC drops (`bgrun-container-guard` exits `70` on `XPC connection error`, and callers still verify fresh output artifacts such as `linuxgate/out/<sha>/progress.log`).

## References

- [`../../docs/ci-runners.md`](../../docs/ci-runners.md) — runner label mapping, private CI and public fallback policy, spend guardrails, and `bin/ci-capacity-fallback` (`config/ci-capacity.toml`).
- [`../vm-and-containers/SKILL.md`](../vm-and-containers/SKILL.md) — cross-runtime decision matrix, `vmnet`/Tailscale coexistence, and `ports.yml` `80`/`443` vs `8180`/`4432` rules.
- `~/src/cfengine-all/AGENTS.md` ("Linux gate") and `~/src/cfengine-all/docs/local-ci-containers-vs-tart.md` — measured Linux gate timings and coexistence proofs.
