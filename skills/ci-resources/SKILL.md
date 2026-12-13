---
name: ci-resources
description: >-
  Pick and operate CI runners on this machine and remotely: GitHub Actions,
  WarpBuild fallback, Forgejo CI, and confirming whether a run actually
  executed instead of failing silently. For local VMs and containers (Kiri,
  Apple container, Tart, Orchard, Try Omarchy, or remote Hyades podman), route to
  vm-and-containers; for load/slot admission rules themselves, use watch.
---

# Pick and verify a CI runner

Canonical source: `skills/ci-resources/SKILL.md` (linked globally by `bin/skill-everywhere`). For choosing or operating local VMs and containers (**Kiri**, **Apple `container`**, **Tart/Orchard**, **Try Omarchy**, and **remote `hyades-podman`**), load [`../vm-and-containers/SKILL.md`](../vm-and-containers/SKILL.md) and the runtime-specific skill below.

## Pick first (CI-first rule)

Heavy builds and full test suites run on CI first (`load-watch ci decide <dir> remote|local`), while every PR still requires a focused local changed-file test pass gated through `~/.local/bin/bgrun`. CI is an extra gate, never a substitute for the focused local check.

| Need | Pick | Why & reference |
| --- | --- | --- |
| macOS arm64 heavy build (bottle, desktop) | GitHub `macos-26` (free, public repos); WarpBuild `warp-macos-26-arm64-6x` **fallback only** on outage or 3 vCPU/7 GB OOM (`docs/ci-runners.md`) | Free on public repos; WarpBuild is fallback-only (operator ruling 2026-11-25) |
| Linux x64 CI (general) | GitHub `ubuntu-latest` (WarpBuild `warp-ubuntu-2404-x64-4x` **fallback only** when GitHub runners fail/stall) | Free on public repos; zero local Mac load |
| MIT / SIPB container builds & `*.sipb.cloud` deploys | Forgejo/Hyades (`hyades-podman`, legacy alias `hyades-docker`, plus `forgejo-ci`) | Public MIT hosting, x86_64 `podman`/`buildah` runner |
| Local Linux Docker, Compose, `buildx`, `Forge`, k3s, `kiri machine` | [`../kiri/SKILL.md`](../kiri/SKILL.md) (`kiri`, default `docker` context on `bigmac`) | Fast shared microVM (~2.5 ms start; keeps `8180`/`4432` off Caddy `80`/`443`) |
| Offline root Linux gate (`~/src/cfengine-all`), per-container VM isolation | [`../apple-container/SKILL.md`](../apple-container/SKILL.md) (`container --network none`) | Hardware microVM per container; `bgrun` wraps with `bgrun-container-guard` |
| macOS VMs (`state1-vm`) or full kernel/systemd Linux VMs | [`../tart/SKILL.md`](../tart/SKILL.md) (`tart` + loopback TLS Orchard) | Apple Silicon has no nested virt for CI macOS VMs |
| GUI Arch/Omarchy Linux desktop, or opportunistic local `linux/aarch64` + `systemd` + `pacman` checks (when already up) | [`../try-omarchy/SKILL.md`](../try-omarchy/SKILL.md) (`Try Omarchy.app`, probe with `bin/ade-try-omarchy-status`) | VirGL GPU acceleration; probe read-only and never auto-launch unasked; trusted code only |

## Confirm a run really executed

1. **GitHub / Forgejo Actions:** Check both `status` and `conclusion` (`gh-pr-wait` / `bin/gh_pr_infra.py` treats `infra_not_acquired` separately from test failures and falls back cleanly via `config/ci-capacity.toml` / `bin/ci-capacity-fallback`).
2. **Local `bgrun` + Apple `container`:** An exit `0` alone does not prove `container run` executed when XPC drops (`bgrun-container-guard` exits `70` on `XPC connection error`, and callers still verify fresh output artifacts such as `linuxgate/out/<sha>/progress.log`).

## References

- [`../../docs/ci-runners.md`](../../docs/ci-runners.md) — runner label mapping, WarpBuild fallback policy, spend guardrails, and `bin/ci-capacity-fallback` (`config/ci-capacity.toml`).
- [`../vm-and-containers/SKILL.md`](../vm-and-containers/SKILL.md) — cross-runtime decision matrix, `vmnet`/Tailscale coexistence, and `ports.yml` `80`/`443` vs `8180`/`4432` rules.
- `~/src/cfengine-all/AGENTS.md` ("Linux gate") and `~/src/cfengine-all/docs/local-ci-containers-vs-tart.md` — measured Linux gate timings and coexistence proofs.
