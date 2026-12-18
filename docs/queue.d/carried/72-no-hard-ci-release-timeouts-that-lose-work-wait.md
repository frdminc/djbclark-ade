---
id: 72
status: open
order: 9
---
**No hard CI/release timeouts that lose work; wait, then compare alternative build paths** (operator, 2026-11-17; WarpBuild clause updated 2026-11-25): replace hard CI/release timeouts that raise-and-abandon (e.g. sudo-secretspec `packaging/release.py` `watch_run`'s bounded watch that fails the release when a runner queue/cancel stalls) with: keep waiting (bounded but not work-dropping), and when a build is taking too long or a runner is unavailable, compare other ways to build it — a local `bg` build, or WarpBuild (`warp-macos-26-arm64-6x` for the macOS bottle) **only as a fallback when GitHub-hosted runners are unavailable or failing** (per the 2026-11-25 fallback-only ruling in `docs/ci-runners.md`; do not switch passing jobs for speed alone while GitHub-hosted runners are available) — rather than hard-failing. Applies to sudo-secretspec release gating and any other CI/release wait. Do not mark a job done on a timeout; the timed-out work is still running and must be reconciled, not abandoned.
