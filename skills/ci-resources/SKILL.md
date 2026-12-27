---
name: ci-resources
description: >-
  Pick and operate CI runners on this machine and remotely: GitHub Actions,
  free cloud runners and owned overflow for private Linux CI, WarpBuild for fallback, and how to confirm that a job
  executed. For local VMs and containers (Kiri,
  Apple container, Tart, Orchard, or Try Omarchy), route to
  vm-and-containers; for load/slot admission rules themselves, use watch.
---

# Pick and verify a CI runner

Canonical source: `skills/ci-resources/SKILL.md` (linked globally by `bin/skill-everywhere`). For choosing or operating local VMs and containers (**Kiri**, **Apple `container`**, **Tart/Orchard**, and **Try Omarchy**), load [`../vm-and-containers/SKILL.md`](../vm-and-containers/SKILL.md) and the runtime-specific skill below.

## Pick first (CI-first rule)

Heavy builds and full test suites run on CI first (`load-watch ci decide <dir> remote|local`), while every PR still requires a focused local changed-file test pass gated through `~/.local/bin/bgrun`. CI is an extra gate, never a substitute for the focused local check. On a Linux host without `sudo-ask` (`vps-hub`) an undecided directory is implicit `ci` (`load-watch ci status DIR`; `docs/context-hygiene.md`): no `ci decide` is needed, and `local` cannot be recorded there.

| Need | Pick | Why & reference |
| --- | --- | --- |
| macOS arm64 CI (bottle, desktop) | Private org repo: on-demand Tart or capped WarpBuild opt-in. Public repo: GitHub `macos-26`, with WarpBuild fallback on outage or 3 vCPU/7 GB OOM | Use versioned labels and verify the runner started |
| Linux x64 CI (general) | Private org repo: Groundbox → Ubicloud → Blacksmith → owned ephemeral overflow → block. Public repo: GitHub `ubuntu-latest`, with WarpBuild fallback on runner failure | Free public runner by default |
| MIT / SIPB container builds | Recovered private repos follow the private Linux runner policy. Verify registry access separately. | `forgejo.mit.edu/djbclark/*` is treated as lost as of 2026-12-14. Recovery uses local history and private `frdminc` repositories. The `SIPB/*` upstreams on `forgejo.mit.edu` remain public. On 2026-12-26, Hyades `*.sipb.cloud` deployment recovery and `hyades-podman` were retired, and `frdminc/hyades-bench` was archived. |
| Local Linux Docker, Compose, `buildx`, `Forge`, k3s, `kiri machine` | [`../kiri/SKILL.md`](../kiri/SKILL.md) (`kiri`, default `docker` context on `bigmac`) | Fast shared microVM (~2.5 ms start; keeps `8180`/`4432` off Caddy `80`/`443`) |
| Offline root Linux gate (`~/src/cfengine-all`), per-container VM isolation | [`../apple-container/SKILL.md`](../apple-container/SKILL.md) (`container --network none`) | Hardware microVM per container; `bgrun` wraps with `bgrun-container-guard` |
| macOS VMs (`state1-vm`) or full kernel/systemd Linux VMs | [`../tart/SKILL.md`](../tart/SKILL.md) (`tart` + loopback TLS Orchard) | Apple Silicon has no nested virt for CI macOS VMs |
| GUI Arch/Omarchy Linux desktop, or opportunistic local `linux/aarch64` + `systemd` + `pacman` checks (when already up) | [`../try-omarchy/SKILL.md`](../try-omarchy/SKILL.md) (`Try Omarchy.app`, probe with `bin/ade-try-omarchy-status`) | VirGL GPU acceleration; probe read-only and never auto-launch unasked; trusted code only |

Follow the [staged private runner runbook](../../docs/ci-self-hosted.md) for
runner group enrollment and run `bin/ade-ci-label-lint --private <checkout>`
with PyYAML before approving private workflow changes. Public repositories
stay on free GitHub-hosted runners and may opt into fork-CI offload and hosted
capacity fallback. Public fork PRs never execute on self-hosted runners.
Personal private repositories use repo-level registration unless transferred
to an organization. Defer a permanent macOS runner.

**2026-12-27.** Prefer live, no-card Groundbox (3,000 Linux x64 2-vCPU
minutes/month, half-rate Flex), then live Ubicloud standard Linux, then
Blacksmith (3,000 free minutes). Ubicloud has 30 GB cache per repo with
transparent cache on and SSH debugging. Its $2.50 invoice credit can cover
2,000 standard 2-vCPU minutes at $0.00125/min, with 1,250 retained as the
advertised planning floor. Verify the first invoice with usage. VMs,
Managed Postgres, Kubernetes and AI inference share the credit. Keep premium
disabled. Ubicloud's required card is the approved exception, limited to
$5/year by the virtual card. The $5 console cutoff checks every five minutes.
Keep payment methods off the other providers.

Groundbox bills per second and Ubicloud has a one-minute floor. Use Groundbox
for high-frequency short jobs like `techno-euphora` (about 613 of 3,000
minutes/mo at 5,000 runs averaging 7.36 billed seconds, versus at least
$6.25 on Ubicloud). Use Ubicloud for lower-frequency jobs like `peer-link`.
Keep its private and total quotas at 4–8 vCPU and public at 0. New accounts
default to 2 vCPU and the sliders top out at 8. Keep the $1 usage alert.

Groundbox Free caps jobs at 60 minutes and shares its monthly allowance
with public repos below 50 stars. Overrun draws down the remaining one-time
$5 credit before stopping or falling back. Keep public CI GitHub-hosted and
leave Groundbox interception off. Only eligible public organization repos
with 50+ stars and the separate open-source app get a separate pool.

Use ephemeral owned slots for overflow and trusted internal jobs, then block
when capacity runs out. WarpBuild is an emergency/macOS opt-in under the
existing $2/job and $10/month caps in
[`config/ci-capacity.toml`](../../config/ci-capacity.toml).

Restrict `groundbox-for-organizations` and `ubicloud-managed-runners` to
**Only select repositories** and select private repos only. Third-party
runner jobs must be read-only and use neither `secrets.*` nor `environment:`.
Keep release/merge gates and jobs with write permission on GitHub-hosted or
trusted owned runners. Keep fork PRs on GitHub-hosted.

```yaml
runs-on: ${{ vars.CI_RUNNER || 'groundbox-2vcpu-ubuntu-2404' }}
permissions:
  contents: read
```

Use `groundbox-flex-2vcpu` for jobs that can wait. Leave the
account-wide **Groundbox first** interception off. Keep the app's
least-privilege Actions/Contents/Metadata read and organization runner write
permissions. Keep **Variables: read/write**, **Every feature** and
Groundbox automatic switching disabled for repos using this pattern.
`CI_RUNNER` holds a full label. Groundbox's `groundbox` and `github` mode
values would stall jobs, and its hosted fallback can fail under the $0
Actions budget. Set the variable manually or through ADE. For owned overflow,
use `ade-linux-x64` on registered Linux x64 slots only.
Groundbox JIT runners join the GitHub organization **Default** runner group.
Ensure that group allows the repo. Groundbox **assigned** with GitHub
**queued** is a reason to check group access. Keep the app itself limited to
the selected private repositories.

The 5 GB Groundbox remote cache works from GitHub-hosted runners without
using Groundbox CI minutes. Use `cache:read` on eligible PRs and
`cache:write` on trusted default-branch runs only. Keep credentials out
of forks. Skip remote Docker Builds for routine CI because billing includes
the 10-minute idle timeout. See the runbook for cache limits and the
Dec 27 pilot results.

Use [the private fallback runbook](../../docs/ci-runners.md#private-linux-capacity-and-fallback)
for credit checks, exclusions and the read-only recommendation command.

## Confirm a run really executed

1. **GitHub Actions.** Check both `status` and `conclusion` (`gh-pr-wait` / `bin/gh_pr_infra.py` treats `infra_not_acquired` separately from test failures and falls back cleanly via `config/ci-capacity.toml` / `bin/ci-capacity-fallback`).
2. **Local `bgrun` + Apple `container`:** An exit `0` alone does not prove `container run` executed when XPC drops (`bgrun-container-guard` exits `70` on `XPC connection error`, and callers still verify fresh output artifacts such as `linuxgate/out/<sha>/progress.log`).

## References

- [`../../docs/ci-runners.md`](../../docs/ci-runners.md) — runner label mapping, private CI and public fallback policy, spend guardrails, and `bin/ci-capacity-fallback` (`config/ci-capacity.toml`).
- [`../vm-and-containers/SKILL.md`](../vm-and-containers/SKILL.md) — cross-runtime decision matrix, `vmnet`/Tailscale coexistence, and `ports.yml` `80`/`443` vs `8180`/`4432` rules.
- `~/src/cfengine-all/AGENTS.md` ("Linux gate") and `~/src/cfengine-all/docs/local-ci-containers-vs-tart.md` — measured Linux gate timings and coexistence proofs.
