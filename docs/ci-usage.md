# Reducing external CI (GitHub Actions) usage without lowering quality

- **Date:** 2026-12-18
- **Repository:** `frdminc/djbclark-ade` (public; `master` protected by active ruleset `27237596` `merge-gate`, `bypass_actors: []`, required checks: `pytest-linux` [Actions `15368`], `context-policy` [Actions `15368`], `adversary-marker` [App `5655191`])
- **Raw dataset:** [docs/ci-usage/2026-12-18-14d-summary.json](ci-usage/2026-12-18-14d-summary.json) (12.4 KB, aggregate counts and job percentiles only, no PII or log excerpts)
- **Builds on:** [#1271](https://github.com/frdminc/djbclark-ade/issues/1271) (tracking), [#1268](https://github.com/frdminc/djbclark-ade/issues/1268) (selective Linux CI shadow pilot, PR #1541), [#1269](https://github.com/frdminc/djbclark-ade/issues/1269) (duration-balanced pytest shards), [#1270](https://github.com/frdminc/djbclark-ade/issues/1270) (time to merge-ready), [#1148](https://github.com/frdminc/djbclark-ade/issues/1148) (merge-base delta gate), PR #1571 (`cd3736adf`, `Tests` concurrency + green-PR-only `adversary-marker`), [docs/ci-notes.md](ci-notes.md), [docs/ci-runners.md](ci-runners.md), [docs/lint-gate.md](lint-gate.md), [docs/review-boundary.md](review-boundary.md), [docs/fleet-load-distribution.md](fleet-load-distribution.md), [skills/ci-resources/SKILL.md](../skills/ci-resources/SKILL.md), and `docs/queue.d/carried/72-*` and `92-*`.

## Executive summary

Over the 14 days ending `2026-12-18T14:27Z`, `frdminc/djbclark-ade` ran **4,630 GitHub Actions workflow runs** consuming an estimated **~38,963 runner-minutes (~649.4 runner-hours, ~46.4 runner-hours/day)**. **`Tests` alone accounts for 95.1% of all runner-minutes (~37,063 min)** because a full `pytest-linux` job holds one of the `frdminc` org's 20 shared hosted Linux slots for **p50 40.4 min / p90 46.8 min**. During the `2026-12-18` PR burst (849 runs in 14.5 h), `pytest-linux` queue wait spiked from **2 s** (normal p50) to **13.8 min p50 / 79.2 min p90 / 98.2 min max**.

PR #1571 (`cd3736adf`, merged `2026-12-18T09:42Z`) already eliminated the single largest historical waste by adding PR `concurrency:` cancellation to `.github/workflows/test.yml` and filtering `.github/workflows/adversary-marker.yml` to green PR `Tests` runs. Four major waste sources remain:

1. **Unconsumed `ci/run/*` offloads from `vps-hub` (`bgrun`/`bg-offload`):** 22 minutes after `site-public-djbclark` commit `862e1dd` (`2026-12-18T04:42Z`) enabled NixOS GNU shims in `bg-offload` alongside `6b0c880` (`2026-12-17T17:34Z`, Linux implicit `ci`), `bgrun` began offloading cheap local checks (`ade-lint` = **2.33 s** locally) to full `Linux CI` runs. **7/7 runs were cancelled (100% unconsumed), 7/7 duplicated a SHA that already had a `pull_request` `Tests` run**, burning 86.7 runner-minutes in 9 hours (~3,200–9,000 min/14d if unchecked).
2. **`push:master` repeats of full `Tests`:** 235 master pushes consumed **~7,499 runner-minutes (19.2% of all repo CI)** with a **0.85% failure rate (2/235)** because `master` is PR-only behind required `pytest-linux` + `context-policy` + `adversary-marker`.
3. **Intermediate PR heads & skill-only PRs running the 40-min full suite:** 904 `Tests` PR runs across 244 PRs (**3.70 runs/PR**; **660 non-final heads**). `skills/**/*.md` (+ docs/changelog) PRs are **5.7% (14/244)** and narrow 1–4 code-file PRs are **43.9% (107/244)**.
4. **Secondary-workflow churn:** 11 active non-required workflows lacked `concurrency:` (**108 superseded in-flight runs/14d** — fixed in this PR's separate commit), 4 workflows double-fire `push` + `pull_request` on the same SHA (**160 duplicate runs/14d**), and `nats-runtime.yml` triggers on `bin/**` + `config/**` on `master` (165 runs/14d).

---

## I. 14-day baseline measurement (2026-12-04T14:27Z – 2026-12-18T14:27Z)

Method: Complete 14-day run inventory via date-windowed `gh api repos/frdminc/djbclark-ade/actions/runs` (exact count **4,630 unique runs**, zero pagination clipping). Job-level queue wait (`started_at - created_at`) and execution time (`completed_at - started_at`, separating jobs cancelled before runner start where `started_at == created_at` and zero steps started so queued wait is not miscounted as execution) were measured on a **252-run stratified sample** (all 7 `ci/run/*`, 150 `Tests` runs across Dec 4–17 and Dec 18, and 8 completed runs per other workflow with >=8 runs). `Tests` 14-day runner-minutes are **stratum-weighted** by `(is_dec18, event, conclusion)`. PR file scopes come from GraphQL for all **244 PRs created** (**236 merged**) in the 14-day window.

### A. Runs by trigger

| Trigger | Runs (14 d) | Share | Success | Failure | Cancelled | Skipped / Other |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `pull_request` | 2,160 | 46.7% | 1,582 | 290 | 281 | 7 (active/startup) |
| `workflow_run` (`adversary-marker`) | 1,138 | 24.6% | 971 | 28 | 96 | 43 (40 skipped, 3 queued) |
| `push:master` | 933 | 20.2% | 881 | 27 | 23 | 2 (active) |
| `push:other_branch` | 297 | 6.4% | 269 | 16 | 6 | 6 (skipped) |
| `workflow_dispatch` | 71 | 1.5% | 63 | 3 | 3 | 2 (startup_fail/queued) |
| `schedule` | 24 | 0.5% | 14 | 10 | 0 | 0 |
| `push:ci/run/*` (`Linux CI`) | 7 | 0.2% | 0 | 0 | **7** | 0 |
| **Total** | **4,630** | **100%** | **3,780** | **374** | **416** | **60** |

### B. Runner-minutes and queue wait by workflow and key job

| Workflow | Runs | Sample | Est. 14 d runner-min | Share of min | Key job exec p50 / p90 | Normal queue p50 / p90 | Dec 18 queue p50 / p90 (max) |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| `Tests` | 1,140 | 150 | **37,063.0** | **95.1%** | `pytest-linux`: 37.2m / 46.5m (full pass: 40.4m / 46.8m; docs-skip: 9.0 s)<br>`context-policy`: 1.75m / 2.35m | `pytest-linux`: 2 s / 85 s<br>`context-policy`: 2 s / 59 s | `pytest-linux`: 13.8m / 79.2m (98.2m)<br>`context-policy`: 13.4m / 74.1m (112.7m) |
| `NATS coordination conformance` | 287 | 8 | 791.0 | 2.0% | `protocol`: 2.17m / 2.53m<br>`plugin-loader`: 0.47m / 0.52m | 2 s / 2 s | — |
| `Adversary marker` | 1,215 | 8 | 351.8 | 0.9% | `resolve`: 0.12m / 0.13m (+ `marker`: ~0.22m) | 2 s / 2 s | — |
| `NATS runtime distribution` | 165 | 8 | 307.3 | 0.8% | `deployment-package`: 1.40m / 1.57m<br>`runtime`: 0.47m / 0.58m | 2 s / 22 s | 8–24 s |
| `Gitleaks` | 1,131 | 8 | 169.7 | 0.4% | `Gitleaks`: 0.13m / 0.17m | 2 s / 135 s | 45.0m / 106.3m (106.3m) |
| `Router quota taxonomy` | 222 | 8 | 94.4 | 0.2% | `routing`: 0.43m / 0.45m | 1 s / 2 s | 95 s |
| `Linux CI` (`ci/run/*`) | 7 | 7 | 86.7 | 0.2% | `pytest (tests/)`: 12.2m / 25.9m (all 7 cancelled) | n/a | 7.7m / 19.3m (73.0m) |
| `Roster` | 249 | 8 | 32.7 | 0.1% | `publish`: 0.13m / 0.17m | 2 s / 61 s | 6 s |
| `Self-session evidence` | 57 | 8 | 22.7 | 0.1% | `focused`: 0.40m / 0.45m | 2 s / 2 s | — |
| `NATS backup recovery` | 80 | 8 | 21.5 | 0.1% | `isolated-recovery`: 0.27m / 0.32m | 2 s / 2 s | 22 s / 58.0m (67.3m) |
| Other 7 workflows combined | 77 | 29 | 22.4 | 0.1% | 0.16m – 2.96m | 2 s – 156 s | 7–18 s |
| **Total** | **4,630** | **252** | **38,963.2** | **100%** | — | — | — |

`Tests` breakdown by event: `pull_request` = **29,563.7 min (75.9% of all repo CI)**; `push:master` = **7,499.3 min (19.2% of all repo CI)**.

### C. Superseded runs, PR #1571 impact, and `ci/run/*` unconsumed heuristic

- **Superseded `Tests` PR runs:** Across 904 `Tests` PR runs on 244 PRs (**3.70 runs/PR**; 231/244 pushed >1 head, driven by `bin/ade-pr-open`'s `(#PR)` stamp commit and review fixups), **471 runs (52.1%)** were superseded by a newer head while still active. Before PR #1571 landed (`2026-12-18T09:42Z`), **392 of those 471 ran to completion** (burning ~13,908 gross / ~9,988 net runner-minutes). In the 4.75 hours *after* PR #1571, `Tests` cancellation jumped from 7.8% (85/1,094) to **43.5% (20/46)**, mean burn per cancelled `Tests` PR run fell from **18.0 min** to **6.9 min**, and `Adversary marker` skipped **76.3% (45/59)** of non-green/non-PR triggers.
- **Unconsumed `ci/run/*` heuristic:** A `ci/run/*` run is counted as unconsumed if it was cancelled before completion or duplicated a target SHA that already had an active/completed `pull_request` `Tests` run. By both criteria, **7 of 7 (100%)** were unconsumed:
  - All 7 fired on `2026-12-18` between `05:04Z` and `13:57Z` — starting 22 minutes after `site-public-djbclark` commit `862e1dd` (`04:42Z`) added NixOS GNU shims to `bg-offload` (combining with `6b0c880` on `2026-12-17T17:34Z`, which made Linux hosts without `sudo-ask` implicit `ci`).
  - All 7 were cancelled (`50229321807`, `50235039927`, `50308574905`, `50308605808`, `50308913861`, `50309008714`, `50309916494`); 5 acquired runners and burned **86.7 runner-minutes** before cancellation, while 2 sat queued (up to 73 min).
  - Every target SHA already had a `pull_request` `Tests` run created 1.5–23 minutes earlier, and SHA `f670fb49` was pushed twice to `ci/run/*` in 8 minutes (`50308574905` and `50309916494`).
- **PR file-scope distribution (244 PRs created in 14 d):**
  - Docs / changelog / root prose only (already short-circuited in 9 s by `.github/scripts/pytest-suite-needed.sh`): **34 (13.9%)**
  - `skills/**/*.md` (+ docs/changelog) only: **14 (5.7%)**
  - `.github/**` workflow only: **1 (0.4%)**
  - Narrow code (1–4 non-doc files): **107 (43.9%)**
  - Broad code (5+ non-doc files): **88 (36.1%)**
- **Broken scheduled runs:** `Fork patch release` failed **8/8 (100%)** and `Gitleaks Mirror SHA Scan` failed **2/2 (100%)** (~7.2 min/14d, pure noise).

---

## II. Candidate cuts verified against the code

### 1. `concurrency:` with `cancel-in-progress` on remaining workflows + `ci/base`

- **Code check:** `.github/workflows/test.yml:25-27` and `.github/workflows/gitleaks.yml:13-15` already cancel superseded `pull_request` runs while keeping `master` pushes at `cancel-in-progress: false`. `.github/workflows/adversary-marker.yml:91-93` uses per-head job concurrency (`tests/test_adversary_marker.py:1477` asserts no top-level `concurrency`). Eleven active non-required PR/push workflows still had **no `concurrency:` block**: `nats-coordination.yml`, `nats-runtime.yml`, `nats-recovery.yml`, `nats-integration.yml`, `router-taxonomy.yml`, `self-session-evidence.yml`, `pi-extension-paths.yml`, `pi-clinepass.yml`, `pi-go-accounts.yml`, `fork-inventory.yml`, `fork-tendcf.yml`. Across these workflows, **108 runs** were superseded while still active in 14 days. Separately, `origin/ci/base:.github/workflows/linux-ci.yml` has **no `concurrency:`** block and is stale (`actions/checkout@v4`, `setup-uv@v5`, missing `--with pyyaml`, missing Node 24/esbuild, `timeout-minutes: 45` vs suite p90 `46.8m`).
- **Savings:** ~100–174 runner-minutes + 108–170 runner job slots / 14 d (plus preventing parallel `ci/run/*` piles on the same target SHA once `ci/base` is updated).
- **Quality risk & containment:** **Zero.** None of the 11 workflows is a required check; cancelling a superseded PR/feature-branch head keeps the newest head running, `master` uses `cancel-in-progress: false`, and `workflow_dispatch` uses `dispatch-${{ github.run_id }}` so manual dispatches never cancel each other.
- **Authority & status:** **Lead can do** (in-repo workflows). **Implemented in this PR as a separate commit** for the 11 `master` workflows. Updating/retiring the `ci/base` branch stays a follow-up (separate ref).

### 2. Stop duplicate `push` + `pull_request` triggers and narrow `nats-runtime.yml` paths

- **Code check:** Four workflows set `on.push.paths` *without* `on.push.branches: [master]`: `.github/workflows/nats-coordination.yml:3-6`, `.github/workflows/router-taxonomy.yml:3-6`, `.github/workflows/nats-recovery.yml:3-6`, and `.github/workflows/pi-extension-paths.yml:3-6`. For every same-repo PR (100% of ADE PRs), a branch push fires **both** `push` and `pull_request` simultaneously: **160 SHAs** double-fired in 14 days (79 + 61 + 16 + 4 = 160 redundant runs / ~239 runner jobs). Separately, `.github/workflows/nats-runtime.yml:4-26` triggers on `push` to `master` for `bin/**` and `config/**`, firing **165 times** on unrelated master merges.
- **Savings:** ~250 runner-min + 160 runs (~239 runner slots) from deduplicating `push`+`PR`, plus ~220 runner-min + ~120 runs from narrowing `nats-runtime.yml` `paths:` to actual coord-bundle inputs (`tests/test_coord_bundle_guard_modules.py` already verifies the tar inputs). Total: **~470 runner-min and ~280 runs / 14 d** (~480 job slots off the org queue).
- **Quality risk & containment:** Very low. Matching `test.yml` and `gitleaks.yml` (`push: branches: [master]` + `pull_request:`) still runs every check on every PR and every master merge; pre-PR feature branches remain testable locally or via `workflow_dispatch`.
- **Authority:** **Lead can do** (in-repo workflow edits; kept as proposal here per brief).

### 3. Stop `bgrun` / `load-watch` from offloading cheap local checks on `vps-hub`

- **Code check:**
  - `bin/load-watch:1125-1165`: on Linux without `sudo-ask` (`vps-hub`), every undecided directory resolves to `mode = ci` (`source = implicit`, `operator 2026-12-17`).
  - `~/ops/site-public-djbclark/bin/bgrun:827-945` (`ci_targeted`) only exempts `pytest`/`unittest`/`gradle`/JS test runners *with a file or `-k`/`-t` filter*. It does **not** recognize `bin/ade-lint`, `bin/instruction-lint`, `bin/changelog-fold`, `bin/ade-queue`, `ruff`, `actionlint`, `zizmor`, or `bin/py-lint`.
  - Consequently, `bgrun:1135-1147` routes every lint/validator command on `vps-hub` straight to `bg-offload`, which calls `scripts/github-ci-run` (`bg-offload:1005`) and pushes `ci/run/<sha>-<short>` — starting a **45-minute full pytest suite** on GitHub Actions!
  - **Measured `vps-hub` capacity (2026-12-18):** `8` vCPU (`x86_64` NixOS), `23 GiB` RAM (`9.8–15 GiB` available, `agents.slice` `MemoryMax=18G`), `0` swapins/pageins, `load1` `7.9–10.7` (`1.0–1.34/core`). `bin/load-watch admit --wait 0 --json` natively reads `/proc/meminfo` (`MemAvailable`) and `/proc/vmstat` and exits `0` (`profile: "headless"`, `max_per_core: 2.0`, `min_free_mb: 2048`).
  - **Measured local runtimes on `vps-hub` (2026-12-18):**
    - `python3 bin/ade-lint --repo . --lang python` (708 files): **2.33 s**
    - `bin/instruction-lint --root .`: **0.16 s**
    - `python3 bin/changelog-fold --repo . --check` (519 fragments): **0.12 s**
    - `python3 bin/ade-queue build --check` (201 items): **0.16 s**
- **Proposal:** Add a narrow `ci_cheap_check()` allowlist to `bgrun` (parallel to `ci_targeted()` and `ci_release()`): static linters and read-only validators (`ade-lint`, `instruction-lint`, `changelog-fold --check`, `ade-queue build --check`, `py-lint`, `ruff check`, `shellcheck`, `actionlint`, `zizmor`) stay **local under `load-watch admit`** on both macOS and `vps-hub`, never offloading to `bg-offload`. Keep full suites (`pytest tests/`, `cargo build`, `make`, `nix build`) CI-first. Additionally, raise `BG_OFFLOAD_AFTER` on headless Linux (`profile=headless` with `free_mb >= 4096`) from `60 s` to `300 s` so targeted single-file pytest runs do not spill into a 45-min full CI run during a brief 60 s load blip.
- **Savings:** Prevents **~3,200–9,000 wasted runner-minutes / 14 d** (extrapolating today's 9-hour rate of 7 runs / 86.7 burned min + 2 queued runs across active `vps-hub` reviewers) and stops `ci/run/*` from competing for org runner slots.
- **Quality risk & containment:** **Zero** (actually *improves* quality: callers get the actual lint output in 2.3 s instead of cancelling an unrelated 45-min `Linux CI` run that doesn't even run `ade-lint` or `instruction-lint`). Local load spikes remain bounded by `load-watch admit` (load/core <= 2.0–5.0, `free_mb >= 2048`, `swapins <= 300/s`) and `BG_CPUS`.
- **Authority:** **Needs operator yes** (`AGENTS.md` order 11 & 12: `bgrun` lives in `~/ops/site-public-djbclark/bin/bgrun` and is installed live at `~/.local/bin/bgrun`).

### 4. Dedupe `ci/run/*` offloads in `bg-offload` against existing PR/push runs

- **Code check:** `~/ops/site-public-djbclark/bin/bg-offload:1004-1134` unconditionally invokes `scripts/github-ci-run --no-wait "$ref"`, which creates a brand-new overlay commit (`scripts/github-ci-run:153`) and force-pushes `ci/run/<slug>-<short>`. It never checks whether `head_sha` already has a green or in-flight `pull_request`/`push` workflow run on `$gh_repo`! It also polls every `20 s` (`bg-offload:203`, faster than the 60 s API budget rule) and times out at `BG_OFFLOAD_WAIT=2400 s` (40 min, shorter than `pytest-linux`'s 40.4 min p50!).
- **Proposal:** Before invoking `scripts/github-ci-run`, query `gh run list -R "$gh_repo" --commit "$head_sha" --json databaseId,name,event,status,conclusion,url` (one REST call):
  - If a matching `Tests` (or repo CI workflow) `pull_request`/`push` run for `head_sha` already concluded `success`, print its URL and exit `0` immediately (0 new runs).
  - If one is `queued` or `in_progress`, follow that run (polling at `>= 60 s`) instead of pushing an overlay `ci/run/*` branch.
  - Only push `ci/run/*` when no native workflow run exists for `head_sha` (e.g., an un-PR'd branch in a repo without `on.push`).
  - Raise `BG_OFFLOAD_POLL` default from `20` to `60` s and `BG_OFFLOAD_WAIT` to `3600` s (or return exit 76 with run URL immediately on request).
  - For `frdminc/djbclark-ade`, either update `origin/ci/base:.github/workflows/linux-ci.yml` (add `concurrency:`, `--with pyyaml`, Node 24, `timeout-minutes: 60`) or remove `scripts/github-ci-run` from `djbclark-ade` once `bg-offload` can follow native PR `Tests` runs.
- **Savings:** Would have prevented **7/7 (100%)** of today's `ci/run/*` runs (**86.7 min in 9 h**; **~2,000–3,200 min/14d** for legitimate full-suite offloads on already-pushed PR SHAs).
- **Quality risk & containment:** **Zero.** Reuses an exact-SHA green `Tests` run (`pytest-linux` + `context-policy`), which is strictly *stronger* than `origin/ci/base`'s stale `linux-ci.yml` (which omits `context-policy` and `pyyaml`). Fail closed: only reuse `conclusion == success` on exact 40-hex `head_sha` and `event in (pull_request, push)` (never `skipped` or another SHA).
- **Authority:** **Needs operator yes** for `~/ops/site-public-djbclark/bin/bg-offload` (`AGENTS.md` order 11); **Lead can do** for `scripts/github-ci-run` / `ci/base` in this repo.

### 5. `push:master` `Tests` cadence (scheduled + high-risk paths vs every squash-merge)

- **Code check:** `.github/workflows/test.yml:4-5` runs `Tests` on every `push` to `master`. In 14 days, **235 `push:master` runs** consumed **~7,499 runner-minutes (19.2% of all repo CI)** — yet **233 passed and only 2 failed (0.85%)**, because `master` is PR-only behind ruleset `27237596` (`pytest-linux` + `context-policy` + `adversary-marker` required before merge). `test.yml:26-27` already collapses intermediate pending `master` pushes during bursts, but every serial merge still pays ~40.7 min.
- **Proposal (aligns with #1268's "separate master-cadence change with evidence"):** Keep `context-policy` (~1.8 min) on every `push:master`, keep full `pytest-linux` on `push:master` for high-risk paths (`.github/**`, `bin/adversary_marker.py`, `bin/ade_sign.py`, `lib/ade-sign/**`, `lib/ade-coord/**`, `claude/hooks/**`, `libexec/**`), and run the full `master` `pytest-linux` integration sweep on a **6-hour schedule** (`cron: "17 */6 * * *"`, 4 runs/day = 56 runs/14d) instead of every ordinary merge.
- **Savings:** ~160–180 fewer full `master` `pytest-linux` runs / 14 d = **~5,000–6,000 runner-minutes / 14 d (13–15% of total repo CI)**, freeing ~11–13 runner-hours/day of org concurrency during merge bursts.
- **Quality risk & containment:** Low (only cross-PR semantic merge conflicts between two independently green PRs merged without `strict_required_status_checks_policy`). Contained by: (a) required full PR `pytest-linux` before merge, (b) immediate `push:master` full runs on high-risk security/coord/workflow paths, (c) `context-policy` on every master push, and (d) 6-hourly full `master` scheduled check catching any cross-PR interaction within hours.
- **Authority:** **Lead can do** in `.github/workflows/test.yml` (does not alter PR required check names or ruleset `27237596`), though recommended to confirm with operator via `/steps` since it changes post-merge `master` cadence.

### 6. Path filters & selective Linux CI (#1268 shadow pilot -> skill-only -> intermediate PR heads)

- **Code check:**
  - **Required-check deadlock rule:** Ruleset `27237596` pins `pytest-linux` and `context-policy` as required checks. Using workflow-level `on.pull_request.paths` or `paths-ignore` skips the workflow completely and leaves required checks permanently `Pending` (blocking merge). The safe pattern is ALREADY implemented in `.github/workflows/test.yml:93-229` + `.github/scripts/pytest-suite-needed.sh`: always start `pytest-linux`, run `bin/changelog-fold --check`, evaluate changed files in a cheap step (`id: suite`), gate the heavy steps with `if: steps.suite.outputs.needed == 'true'`, and run a 1-second summary step when `needed != 'true'` so `pytest-linux` still reports **`success`**.
  - **What is already saved:** `.github/scripts/pytest-suite-needed.sh:44-51` short-circuits `CHANGELOG.md`, `changelog.d/*`, `docs/*`, and root prose (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `README.md`, `LICENSE`) in **9.0 s** — covering **34/244 PRs (13.9%)** today.
  - **Shadow pilot (#1268, PR #1541) is merged but OFF:** `gh api repos/frdminc/djbclark-ade/actions/variables` returns `[]` (`ADE_CI_SHADOW_ENABLED` is unset). Moreover, `.github/scripts/pytest-shadow-policy.json` currently admits only 4 VM/container skill files with whitespace-only diffs (`docs/ci-shadow-predictor.md:21-26` notes spacing-only PRs may be too sparse to reach the 100-head gate).
- **Phased proposal:**
  - **Phase 6a (Immediate, zero-risk observation):** Enable `ADE_CI_SHADOW_ENABLED=true` + `ADE_CI_SHADOW_SELECTOR_VERSION` (from `python3 .github/scripts/pytest-shadow-predict.py --version`) and widen the *shadow-only* predictor to all `skills/**/*.md` (+ docs/changelog) PRs mapped to the skill/instruction/roster test suite (`test_skill_frontmatter.py`, `test_instruction_lint.py`, `test_ade_roster.py`, `test_skill_everywhere_all.py`, `test_effective_install_catalog.py`, `test_ci_route_bgrun_contract.py`). Once 100 eligible heads / 2 weeks show zero misses, enforce via `pytest-suite-needed.sh` (running only those ~6 test files in ~5 s inside `pytest-linux` while still reporting `pytest-linux=success`). Saves **~1,200–1,800 min / 14 d** (5.7% of PRs).
  - **Phase 6b (Intermediate PR pushes vs merge-candidate full suite):** 107/244 PRs (43.9%) touch only 1–4 code/test files, and PRs average **3.70 `Tests` runs** (660 non-final heads). Two safe ways to skip full 40-min runs on intermediate pushes while keeping full coverage before merge:
    1. **Draft-PR fast lane (no ruleset edit):** When `github.event.pull_request.draft == true`, `pytest-linux` runs only affected/mapped tests (or exits early with `failure` / neutral-not-mergeable? Caution: GitHub blocks draft merges natively, **but** if a draft flips `ready_for_review` without a new commit, GitHub triggers `pull_request` `ready_for_review` ONLY if `types: [opened, synchronize, reopened, ready_for_review]` is listed — AND the `pytest-linux` check from the draft SHA would already show `success` until re-run!). To prevent a stale draft pass from authorizing merge, **either** (i) make the draft job report `failure` / a separate required `full-suite-verified` check, **or** (ii) use a **GitHub Merge Queue** (`merge_group` event, see `docs/parallel-dev.md` caveat: verify `adversary-marker` compatibility before adopting) where PRs run affected tests (~2–5 min) and `merge_group` runs full `pytest-linux` once before landing on `master` (which simultaneously eliminates `push:master` repeats!).
- **Savings:** Phase 6a (skill-only): **~1,200–1,800 min / 14 d**. Phase 6b (draft/affected intermediate + merge-queue full): **~8,000–12,000 min / 14 d** (20–30% of total CI).
- **Quality risk & containment:** High if done carelessly (stale pass on draft->ready transition, or missed cross-module test). Contained by: (a) never using workflow-level `paths-ignore` on required workflows, (b) #1268's 2-week / 100-head zero-miss shadow gate before enforcing any test selection, (c) fail-closed to full suite on unknown/mixed/hook/coord/workflow diffs, and (d) requiring a fresh full-suite `pytest-linux` pass on the exact merged head before landing.
- **Authority:** Setting repo Actions variables (`ADE_CI_SHADOW_ENABLED`) and any ruleset/merge-queue change **needs operator yes**; predictor/workflow code in this repo is **Lead can do**.

### 7. Local & self-hosted runner capacity + public-repo trust boundary

- **`frdminc/djbclark-ade` is PUBLIC (`visibility: "public"`).**
- **Do NOT register `vps-hub` as a GitHub self-hosted runner on this public repo:**
  - Any GitHub user can open a fork PR modifying `.github/workflows/*.yml`, `tests/`, or `bin/` to execute arbitrary code on a runner that processes `pull_request` events (`docs/threat-model.md`).
  - `vps-hub` hosts live Paseo leads/workers, enrolled NATS coordination (`ade-coord`), local repo checkouts, and outbound tailnet/internet connectivity. A persistent self-hosted runner on `vps-hub` would expose that entire host to fork RCE. Even GitHub's "require approval for first-time contributors" is a human click away from compromise and fails GitHub's own security guidance for public repos.
  - Furthermore, `vps-hub` has 8 vCPU / 23 GiB RAM (`agents.slice` `MemoryMax=18G`, load ~8–11); running 40-minute full `pytest` suites there would contend directly with live Paseo agents.
- **What IS safe:**
  1. **Local pre-push validation on `vps-hub` (under `load-watch admit`):** Running cheap static checks (`ade-lint`, `instruction-lint`, `changelog-fold`, `ade-queue`) and focused changed-file `pytest` runs locally on trusted owner branches before pushing catches bugs in seconds without touching GitHub runners or exposing a self-hosted runner surface.
  2. **Fleet offload (`bg-fleet-offload`, `docs/fleet-load-distribution.md`):** Already shifts local focused tests off the interactive Mac (`bigmac`/`mac`) to headless `vps-hub` or the idle Mac over NATS/SSH — zero GitHub runner usage, zero public-PR attack surface.
  3. **If a self-hosted runner is ever added later (owner-pushes-only):** Only safe if (a) strictly **ephemeral** (`--ephemeral`, one-job disposable microVM/container destroyed immediately after), (b) **network- and host-isolated** from `vps-hub`/tailnet/`sudo-secretspec`, and (c) **never reachable from `pull_request` or `pull_request_target`** (restricted via org runner-group policy + workflow `if: github.event_name == 'push' && github.ref == 'refs/heads/master'`). Given free GitHub-hosted Linux runners for public repos, the ops cost is not justified compared to cutting redundant runs (#1–#6) and sharding (#1269).
  4. **Private repos / Forgejo / Hyades (home rule #37):** Per the **2026-12-14 update** in [docs/ci-runners.md](ci-runners.md) and [skills/ci-resources/SKILL.md](../skills/ci-resources/SKILL.md), `forgejo.mit.edu/djbclark/*` is treated as **lost**; private `frdminc` repos route Linux CI to **WarpBuild** (`warp-ubuntu-2404-x64-4x`, $0.008/min, $10/mo org target), while public repos (`frdminc/djbclark-ade`) stay on free GitHub-hosted runners with WarpBuild fallback-only (`config/ci-capacity.toml`, 2026-11-25 ruling).

### 8. Complementary in-flight work (#1269, #1148, #1270, broken schedules)

- **#1269 (duration-balanced Linux pytest shards):** Does *not* reduce runner-minutes (slightly increases total minutes due to per-shard setup overhead), **but** cuts per-PR wall clock from ~40.4 min to ~12–15 min on 4 shards — reducing how long PRs sit in flight (so fewer pushes overlap and `gh-pr-wait` stops timing out at 35 min). Note the queue trade-off: 4 shards take 4 of the org's 20 slots concurrently, so #1269 should land **after** redundant-run volume (#1–#5) is cut so shards don't worsen org queue saturation.
- **#1148 (merge-base delta static type-check gate):** Runs in **~1–4 s** (`ty`/`pyrefly` or `mypy`) inside `context-policy` (already ~1.8 min) — negligible CI minutes, catch defects before full pytest.
- **Broken schedules:** `fork-patch-release.yml` (8/8 failed) and `gitleaks-mirrors.yml` (2/2 failed) should be fixed or paused until healthy (~7 min/14d + cleaner Actions UI).

---

## III. Ranked recommendation table

| Rank | Recommendation | Est. 14 d savings (runner-min / queue) | Quality risk & containment | Effort | Authority |
| --- | --- | --- | --- | --- | --- |
| 1 | **Already landed (PR #1571):** `Tests` PR `concurrency` + green-PR-only `adversary-marker` | ~9,900–11,000 min + ~1,000 marker jobs | None; verified live 2026-12-18 (PR cancel burn 18m -> 6.9m) | Done | Done |
| 2 | **`bgrun` cheap-check local allowlist on `vps-hub` + `bg-offload` exact-SHA dedupe & 60 s poll** | **~3,200–9,000 min** (prevents unchecked `ci/run/*` growth; 7/7 today were 100% waste) | Zero (improves check fidelity; local bounded by `load-watch admit`) | Small (1–2 h) | **Needs operator yes** (`~/ops/site-public-djbclark/bin/{bgrun,bg-offload}`, `~/.local/bin/`, order 11/12) |
| 3 | **`push:master` `Tests` cadence** (keep `context-policy` + high-risk paths on push; 6-hourly scheduled full `master` suite) | **~5,000–6,000 min** (13–15% of total CI; ~170 full runs) | Low (cross-PR semantic conflict caught within <=6 h; PRs still require full green `pytest-linux`) | Small (1 h) | **Lead can do** in `test.yml` (recommend operator `/steps` sign-off on master cadence) |
| 4 | **Add `concurrency:` to remaining 11 active non-required workflows** | **~100–174 min** + **108–170 runner slots** | Zero (non-required workflows; `master` `cancel-in-progress: false`; dispatches isolated) | Trivial | **Lead can do — IMPLEMENTED in this PR (separate commit)** |
| 5 | **Eliminate duplicate `push`+`PR` triggers (4 workflows) & narrow `nats-runtime.yml` `paths:`** | **~470 min** + **~280 runs (~480 runner slots)** | Very low (matches `test.yml`/`gitleaks.yml` `push: branches: [master]` + `pull_request:`) | Small (30 m) | **Lead can do** (in-repo workflow edits) |
| 6 | **Enable #1268 shadow pilot (`ADE_CI_SHADOW_ENABLED=true`), widen to all `skills/**/*.md`, then enforce after 100-head zero-miss gate** | **~1,200–1,800 min** (5.7% of PRs) | Low (2-week / 100-head shadow gate; keeps `pytest-linux` reporting green via in-job skip) | Medium (shadow 2 wks + 2 h code) | **Needs operator yes** to set repo Actions vars; **Lead can do** predictor/workflow code |
| 7 | **Intermediate-PR affected-tests + merge-queue full `pytest-linux`** (after #1268 proves zero misses) | **~8,000–12,000 min** (20–30% of total CI) | Medium-High if misconfigured; contained by shadow gate, fail-closed diff classifier, and required full-suite `merge_group` gate | Large (multi-slice) | **Needs operator yes** (ruleset / merge-queue enablement); **Lead can do** selector/workflow |
| 8 | **Update or retire `origin/ci/base:.github/workflows/linux-ci.yml`** + fix broken schedules (`fork-patch-release.yml`, `gitleaks-mirrors.yml`) | ~10–90 min + eliminates stale/broken runs | Zero | Small (1 h) | **Lead can do** (in-repo `ci/base` + workflows) |
| 9 | **Do NOT install `vps-hub` as a public-repo self-hosted GitHub runner** | N/A (security boundary) | **Critical risk** (fork PR RCE on live Paseo/NATS host); use local `load-watch admit` + `bg-fleet-offload` instead | None | **Operator policy (hold)** |

**Combined realistic savings (Items 2–6, without waiting for merge queue):** **~10,000–17,000 runner-minutes / 14 days (~26–44% reduction on top of PR #1571's ~25% cut)** and **~400–650 fewer queued job slots / 14 days**, with **zero reduction in PR merge-gate coverage**.

---

## IV. Prior art and docs checked (2026-12-18)

- **Built-in Google Search (`search_web`):** GitHub Actions required status checks with path filters (confirmed workflow-level `paths:`/`paths-ignore` leaves required checks `Pending`, whereas an in-job changed-files step + conditional `if:` reports `Success`), `concurrency: cancel-in-progress` best practices (never cancel deployments/master), and GitHub public-repository self-hosted runner security (fork PR RCE risk, `pull_request_target` hazard, ephemeral + isolated requirement).
- **In-repo & ops code inspected:** `.github/workflows/*.yml` (all 27 files), `origin/ci/base:.github/workflows/linux-ci.yml`, `.github/scripts/pytest-suite-needed.sh`, `.github/scripts/pytest-shadow-*.{py,json}`, `scripts/github-ci-run`, `bin/load-watch` (`implicit_ci_default`, `ci_effective`, `admit`), `bin/ade-pr-open`, `bin/gh-pr-wait`, `~/ops/site-public-djbclark/bin/{bgrun,bg-offload,bg-fleet-offload}`, `config/ci-capacity.toml`, issues `#1271`, `#1268`, `#1269`, `#1270`, `#1148`, `docs/queue.d/carried/{72,92}-*`, `docs/{ci-notes,ci-runners,ci-shadow-evidence,ci-shadow-predictor,lint-gate,review-boundary,fleet-load-distribution}.md`, and live GitHub ruleset `27237596`.
