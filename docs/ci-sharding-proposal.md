# Linux CI Sharding Design Proposal (#1269)

- **Date:** 2026-12-19
- **Status:** Proposal (doc-only; no workflow, ruleset, or runner changes in this PR)
- **Tracking:** [#1269](https://github.com/frdminc/djbclark-ade/issues/1269) (duration-balanced Linux pytest shards), [#1270](https://github.com/frdminc/djbclark-ade/issues/1270) (time to merge-ready and active-timeout reporting)
- **Related context:** [ci-notes.md](ci-notes.md), [ci-runners.md](ci-runners.md), [ci-usage.md](ci-usage.md), [ci-shadow-predictor.md](ci-shadow-predictor.md), [test.yml](../.github/workflows/test.yml), [pytest-suite-needed.sh](../.github/scripts/pytest-suite-needed.sh), [skills/ci-resources/SKILL.md](../skills/ci-resources/SKILL.md)

> **Scope note:** Every timing figure below separates **measured** public GitHub Actions timestamps or repository evidence from **assumed/unavailable** quantities. This document does not modify `.github/workflows/test.yml`, add code under `bin/`, or change required branch checks on `master` (active ruleset `27237596` `merge-gate`, requiring `pytest-linux`, `context-policy`, and `adversary-marker`; see [ci-usage.md](ci-usage.md)).

---

## I. Problem and baseline numbers

The single-runner `pytest-linux` job in [test.yml](../.github/workflows/test.yml) has grown from ~11 minutes in early November to **50–63 minutes** on 2026-12-19. Every PR touching code (and every high-risk `master` push, schedule, or manual dispatch) now blocks roughly an hour per CI round, and already exceeded the former 60-minute cap twice before PR #1672 raised `timeout-minutes` to 75 as a stopgap.

### A. Historical baselines (from issue #1269, #1270, and repository docs)

| Snapshot | Source | Scope | Measured result |
| --- | --- | --- | --- |
| 2026-11-09 | [ci-notes.md](ci-notes.md) | `pytest-linux` PR #324 green run | ~6,103 passed, 19 skipped, 1,375 subtests; setup ~5 s; pytest ~643 s (~10m43s) |
| 2026-12-03 | [#1269](https://github.com/frdminc/djbclark-ade/issues/1269) | `Tests` #5680 (`47104166551`) | 19,037 passed, 171 skipped, 1,453 subtests; pytest 32m17s of 32m38s job |
| 2026-12-03 | [#1269 collection comment](https://github.com/frdminc/djbclark-ade/issues/1269) | Linux cloud checkout `eae09514` (`--collect-only -q`) | 19,212 unique node IDs across 286 files in **32.12 s**; top 3 files: 2,908, 1,315, and 998 cases |
| 2026-12-03 | [#1270](https://github.com/frdminc/djbclark-ade/issues/1270) | 17 PR runs (`Tests` #5657–#5681) + 7 REST job-timestamp checks | PR runs p50 35m25s, p90 38m40s (31m19s–39m); REST job queue 1–2 s; 12/24 exceeded [gh-pr-wait](../bin/gh-pr-wait)'s 35 m limit |
| 2026-12-04–18 | [ci-usage.md](ci-usage.md) | 14-day stratified sample (4,630 runs; 150 `Tests` sampled) | Full-pass `pytest-linux` p50 **40.4 m**, p90 **46.8 m**; `Tests` = 95.1% of ~38,963 runner-min; Dec 18 burst queue spiked from 2 s p50 to **13.8 m p50 / 79.2 m p90 / 98.2 m max** |
| 2026-12-19 | [#1269 comment](https://github.com/frdminc/djbclark-ade/issues/1269) & [test.yml](../.github/workflows/test.yml) | Runs `50490481722` (PR #1668) & `50498399941` (PR #1670) | `50490481722` a1 ~24.2k tests, 59m55s (1 flake fixed by #1671); a2 49m34s; `50498399941` a1 cancelled at 60m18s cap; PR #1672 raised cap 60 -> 75 min |

At HEAD (`d23f7852`), `tests/` contains **365** top-level `test_*.py` files (0 nested under subdirectories), up from 286 on 2026-12-03. The largest files by byte size are `tests/test_self_session.py` (373 KB), `tests/test_ade_worker_run.py` (286 KB), `tests/test_route_agent.py` (208 KB), `tests/test_review_launch.py` (160 KB), and `tests/test_bash_habits_gate.py` (149 KB). File size and case count are **not** runtime; duration weights must come from measured execution reports.

### B. Fresh public Linux CI timing study (2026-12-19, #1270 cross-reference)

All 35 most recent `test.yml` workflow runs on `frdminc/djbclark-ade` were inspected via the public GitHub REST API (`workflow runs`, per-attempt `jobs?per_page=100`, and `check-runs/{id}/annotations`), spanning **`2026-12-19T04:52:20Z` to `2026-12-19T19:07:16Z`** (~14.25 h). Three runs had two attempts, yielding **38 `pytest-linux` job attempts**. Reproducible extraction formula:

- `run_to_job_lag = job.created_at - run.created_at` (attempt 1 only)
- `queue_s = job.started_at - job.created_at`
- `pre_pytest_s = step["Run the test suite"].started_at - job.started_at`
- `pytest_s = step["Run the test suite"].completed_at - step["Run the test suite"].started_at`
- `post_s = job.completed_at - step["Run the test suite"].completed_at`
- Percentiles: `statistics.median` for p50; nearest-rank (`ceil(0.9 * n) - 1`) for p90.

**Outcome classification (all 38 attempts; skipped/cancelled/short-circuit jobs are never counted as full-suite passes):**

| Class | Count | Notes |
| --- | ---: | --- |
| `full_success` | 12 | 7 `pull_request`, 3 `schedule`, 1 `push` (`master`), 1 `workflow_dispatch` |
| `full_failure` | 2 | Ran full suite, exited 1 (`50490481722` a1, `50449375795` a1); both passed on attempt 2 |
| `full_cancelled` | 6 | 1 timeout-cap hit (`50498399941` a1, `1h0m0s`); 5 superseded PR concurrency cancels |
| `short_circuit_success` | 10 | [pytest-suite-needed.sh](../.github/scripts/pytest-suite-needed.sh) or low-risk `master` push skip (~8–12 s) |
| `early_fail` | 3 | Failed at `Validate changelog fragments` (0 s step) before pytest started |
| `early_cancel` | 3 | Superseded before pytest started |
| `in_progress` | 2 | Active at collection time; excluded from duration statistics |

**Measured timing summary (GitHub-hosted `ubuntu-latest`):**

| Cohort / Metric | n | Min | p50 | p90 (nearest-rank) | Max | Mean |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `full_success` total job duration | 12 | 47m19s | **50m32s** | **56m49s** | **62m43s** | 51m57s |
| `full_success` pytest step only | 12 | 47m05s | **50m08s** | **56m34s** | **62m18s** | 51m39s |
| `full_success` `pre_pytest_s` | 12 | 9 s | 12 s | 21 s | 23 s | 15 s |
| `full_success` `queue_s` | 12 | 5 s | 6 s | 21 s | 45 s | 12 s |
| `full_success` `post_s` | 12 | 2 s | 3 s | 5 s | 5 s | 4 s |
| `full_done_exec` (success + test fail) job | 14 | 47m19s | 51m28s | 59m55s | 62m43s | 52m43s |
| `full_done_exec` pytest step only | 14 | 47m05s | 51m08s | 59m35s | 62m18s | 52m25s |
| `pr_full_success` job duration | 7 | 48m26s | 49m38s | 55m07s | 55m07s | 50m44s |
| `all_attempts` `queue_s` | 38 | 0 s | 7 s | 45 s | **7m03s** | 26 s |
| `run_created → job_created` (att 1) | 35 | 0 s | 1 s | 12 s | 19 s | 3 s |

Notable individual attempts in this window (raw step-level data; `master` push `50514560132` already passed the old 60-minute cap after PR #1672 raised it to 75 m; `context-policy` on that same run took 87 s):

| Run ID | Att | Event | Conclusion | Queue | Pre-pytest | Pytest | Post | Total job | SHA (branch) |
| --- | ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `50514560132` | 1 | `push` | `success` | 7 s | 20 s | 3,738 s | 5 s | 62m43s | `d23f7852` (`master`) |
| `50519999485` | 1 | `workflow_dispatch` | `success` | 6 s | 12 s | 3,394 s | 3 s | 56m49s | `7deabdb6` (`cand-1655`) |
| `50447827984` | 1 | `pull_request` | `success` | 5 s | 11 s | 3,293 s | 3 s | 55m07s | `4f80c039` (`self-session-preaccept-reroute`) |
| `50508764107` | 1 | `pull_request` | `success` | 6 s | 11 s | 3,116 s | 2 s | 52m09s | `f2c7f1c9` (`ci-timeout-75`) |
| `50514176545` | 1 | `schedule` | `success` | 5 s | 13 s | 3,083 s | 4 s | 51m40s | `b52d75d0` (`master`) |
| `50498482604` | 1 | `pull_request` | `success` | 13 s | 19 s | 3,053 s | 4 s | 51m16s | `5f60bc15` (`uparrow-test-flake`) |
| `50484343098` | 1 | `schedule` | `success` | 21 s | 23 s | 2,963 s | 3 s | 49m49s | `f7f303f6` (`master`) |
| `50446673112` | 1 | `pull_request` | `success` | 45 s | 12 s | 2,963 s | 3 s | 49m38s | `4ff49d38` (`pi-pool-acceptance`) |
| `50490481722` | 2 | `pull_request` | `success` | 17 s | 21 s | 2,948 s | 5 s | 49m34s | `6ddbfcb3` (`set-model-sync-credential`) |
| `50498399941` | 2 | `pull_request` | `success` | 11 s | 18 s | 2,913 s | 5 s | 48m56s | `cc2514c9` (`firecrawl-host-note`) |
| `50449375795` | 2 | `pull_request` | `success` | 5 s | 9 s | 2,894 s | 3 s | 48m26s | `d6db7bd6` (`clinepass-account-binding`) |
| `50446522276` | 1 | `schedule` | `success` | 6 s | 11 s | 2,825 s | 3 s | 47m19s | `700abcae` (`master`) |
| `50490481722` | 1 | `pull_request` | `failure` | 7 s | 17 s | 3,575 s | 3 s | 59m55s | `6ddbfcb3` (`set-model-sync-credential`) |
| `50449375795` | 1 | `pull_request` | `failure` | 6 s | 11 s | 3,271 s | 2 s | 54m44s | `d6db7bd6` (`clinepass-account-binding`) |
| `50498399941` | 1 | `pull_request` | `cancelled` (`1h0m0s`) | 7 s | 18 s | 3,597 s | 3 s | 60m18s | `cc2514c9` (`firecrawl-host-note`) |

Note on `50490481722` a1: REST step timestamps measure **3,575 s**, whereas the `#1269` comment recorded pytest's internal wall clock as **3,570 s** (~5 s difference for `uv`/process startup and teardown). Also note the outlier queue delay of **423 s** on `50524958870` (early changelog failure) and **155 s** on `50445640185` (cancelled at 37m32s). Total runner-minutes consumed in this ~14.25 h slice across completed/cancelled full-suite attempts were **888.4 raw min** (**897 whole-minute rounded**: `full_success` 629, `full_failure` 115, `full_cancelled` 153), plus 10 rounded min for the 10 short-circuits.

**Per-shard duplicated startup/teardown breakdown (measured on `full_done_exec`, n=14):**

| Step | Min | p50 | Max |
| --- | ---: | ---: | ---: |
| `Set up job` | 1 s | 1.5 s | 3 s |
| `Checkout` (`fetch-depth: 0`) | 4 s | 5 s | 7 s |
| `Validate changelog` + `Paseo manifest` + `suite` decision | 0 s | 0 s | 1 s each |
| `Set up uv` | 1 s | 2 s | 4 s |
| GNU tool wrappers | 0 s | 0 s | 0 s |
| `actions/setup-node@v6` | 0 s | 1 s | 7 s |
| Expose trusted Node 24 + `ade_sign.test.js` | 0 s | 1 s | 4 s |
| `esbuild` install (`$RUNNER_TEMP/ade-cjs-fixture`) | 1 s | 2 s | 3 s |
| Post steps (`setup-node`, `setup-uv`, `checkout`, `Complete job`) | 0 s | 0 s | 1 s each |

Per-shard runner overhead is therefore **~15–26 s measured** (`pre_pytest_s` p50 12 s / p90 21 s + `post_s` p50 3 s / p90 5 s), excluding `queue_s` (p50 6 s / p90 21 s when uncongested).

**Measured vs. assumed / unavailable:**
- *Measured:* REST timestamps (`created_at`, `started_at`, `completed_at`), step durations (integer-second granularity), check annotations, current `tests/` file count (365), and GitHub plan/runner documentation below.
- *Unavailable / not measured in this study:* per-file and per-test runtime weights; exact `setup-uv` cache hit/miss status across all 38 jobs; runner image patch version / underlying VM CPU variance; exact `adversary-marker` end-to-end latency after `pytest-linux` completes; PR push-to-job-creation delay beyond `run.created_at → job.created_at`; and **actual** shard speedup or cold-cache / repeated-collection cost. If every shard imports and collects only its assigned files, collection overhead should shrink proportionally, whereas invoking `pytest tests/` with a filter on *every* shard would repeat the ~32 s (2026-12-03 measurement; **likely longer now** with 24.2k tests — unmeasured) collection N times.

**#1270 cross-reference:** Per [#1270](https://github.com/frdminc/djbclark-ade/issues/1270), PR-triggered runs (not `master` repeats) calibrate what leads experience against `gh-pr-wait`'s 35 m default waiter limit; in this Dec 19 window, **12/12** completed full-suite runs exceeded 35 m (even the fastest schedule run was 47m19s). Splitting PR wait into queue, execution, and marker phases remains essential, and macOS overflow stays fallback-only under [ci-runners.md](ci-runners.md).

---

## II. Options compared

GitHub's [GitHub-hosted runners reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) shows that standard `ubuntu-latest` runners for **public repositories** already provide **4 vCPU, 16 GB RAM, and 14 GB SSD** free of charge (private repos receive 2 vCPU / 8 GB). Any intra-runner parallelism option therefore targets those 4 cores unless paid larger runners are introduced, which conflicts with the free public-runner default in [ci-runners.md](ci-runners.md).

| Dimension | (a) Single runner (status quo) | (b) `pytest-xdist` (`loadfile` / `loadgroup`) | (c) Static duration-balanced file shards (matrix) |
| --- | --- | --- | --- |
| Wall-clock potential (unmeasured) | Baseline: p50 **50m32s**, p90 **56m49s**, max **62m43s** | Bounded by 4 vCPU on `ubuntu-latest` (or paid larger runner); **unknown** speedup until benchmarked | Ideal compute bound ~1/N + slowest-file skew + ~15–26 s setup + plan/aggregate (~30–60 s est., **assumed**) |
| Isolation | Full single-VM isolation | Shared OS, `/tmp`, loopback ports, env, and CPU/RAM contention across workers | Full **separate VM** per shard (no cross-shard port, `/tmp`, or env collisions) |
| Repo prior art | Current [test.yml](../.github/workflows/test.yml) (75 m stopgap) | 2026-11-09 local `-n auto`: 6,043 passed / 63 failed in 613.6 s (vs ~643 s serial; matched container noise, not CI-proven) | Issue [#1269](https://github.com/frdminc/djbclark-ade/issues/1269) target architecture |
| Failure & flake surface | Single failure exits at ~50–63 m | Risk of subprocess/filesystem races, timing flakes, and noisy interleaved logs | File-level locality preserved; `fail-fast: false` collects every shard in one round |
| Scheduling skew | N/A | Dynamic pull scheduling (`loadfile` keeps each file on one worker; `loadgroup` groups `@pytest.mark.xdist_group` while **unmarked tests fall back to `load`**) | Static LPT balance; requires periodic duration refresh and unknown-file default weight |
| Concurrency / slot cost | 1 of 20 org slots ([Actions limits](https://docs.github.com/en/actions/reference/limits)) | 1 slot (4 cores used on public VM) | N slots simultaneously (e.g., 4 shards = 20% of Free-plan org pool) |
| Cost (public vs fallback/private) | Free public; ~52 min/run if billed | Free public; paid larger runner violates default policy | Free public; ~N×0.4 min setup overhead + slight rounding inflation if ever billed |
| Complexity | Lowest | Low YAML; medium test-audit burden | Medium: manifest + planner + shard matrix + aggregate gate |

### Prior art checked

1. **`pytest-xdist` distribution modes** ([pytest-xdist docs](https://pytest-xdist.readthedocs.io/en/stable/distribution.html)):
   - `--dist loadfile` keeps all tests in a file on one worker, preserving module/file-level fixtures and intra-file state.
   - `--dist loadgroup` pins tests carrying `@pytest.mark.xdist_group(...)` to one worker (multiple marks combine lexically into a merged group name), **but distributes unmarked tests via `--dist load`**, which breaks intra-file ordering unless every file is marked.
   - `--dist worksteal` starts evenly and steals queued items when a worker drops below two queued tests.
   - Because standard public `ubuntu-latest` has 4 vCPUs and many ADE tests spawn subprocesses (Node, git, shell wrappers), `-n 2 --dist loadfile` is worth including as a **benchmark comparator** alongside 2- and 4-shard matrices, not as the assumed winner.
2. **`pytest-split`** ([jerry-git/pytest-split](https://github.com/jerry-git/pytest-split)):
   - Stores per-test durations in `.test_durations` (`--store-durations`) and splits with `--splits N --group K`.
   - Offers `duration_based_chunks` (keeps absolute/relative order; incompatible with randomizers) and `least_duration` (greedy least-loaded assignment; better balance, keeps relative order).
   - Assigns **average known duration** to tests missing from `.test_durations`, preventing silent drops when tests are added.
   - Trade-off for this repo: splits at test-case level (so a single file could be split across VMs unless customized) and runs full collection on every shard.
3. **`pytest-shard`** ([AdamGleave/pytest-shard](https://github.com/AdamGleave/pytest-shard)):
   - Splits individual test cases via SHA-256 hash of node ID (`--shard-id=I --num-shards=N`).
   - Simple and requires no stored durations, **but explicitly ignores test runtimes**, risking severe stragglers on skewed suites, and still collects the full tree on every shard.

**Why file-level static LPT sharding is preferred over hash or equal-count splits:** As [#1269](https://github.com/frdminc/djbclark-ade/issues/1269) demonstrated, one file holds ~15% of collected cases (2,908 / 19,212 on 2026-12-03). File-level LPT preserves intra-file ordering and fixtures, avoids cross-VM splits of a single module, runs pytest only on each shard's explicit file list (avoiding full-tree collection overhead on every shard), and gives full deterministic auditability of which shard owns every file.

---

## III. Recommended design

### A. Shard manifest format

Commit a human-readable, deterministic JSON manifest (proposed path: `.github/ci/pytest-shard-manifest.json`, generated offline and updated on a controlled cadence — never written directly from untrusted PR runs):

```json
{
  "schema": 1,
  "generated_at": "2026-12-20T00:00:00Z",
  "source": {
    "repo": "frdminc/djbclark-ade",
    "sha": "<40-hex-commit>",
    "run_id": "<actions-run-id>",
    "run_attempt": 1,
    "runner_image": "ubuntu-24.04",
    "python_version": "3.x",
    "node_version": "24.x"
  },
  "default_weight_s": 8.0,
  "serial_only": [
    "tests/test_example_serial.py"
  ],
  "file_weights_s": {
    "tests/test_ade_worker_run.py": 210.4,
    "tests/test_route_agent.py": 145.2,
    "tests/test_self_session.py": 182.7
  }
}
```

The numbers above are **illustrative schema examples, not measured durations**. File weights are the sum of `setup + call + teardown` seconds per file from a canonical serial benchmark run (plus a recorded `default_weight_s` computed as e.g. `max(1.0, round(p50_file_weight_s, 1))`). Using `p50` (or trimmed mean) rather than raw mean avoids skewing new-file estimates upward because of a few multi-minute outlier files, while keeping new files heavy enough not to all pile into one shard. (Compare `pytest-split`'s mean-of-known fallback.)

### B. LPT greedy assignment with deterministic tie-breaks

At workflow `plan` time (not hard-coded per-shard lists, so newly added or deleted files are always handled immediately):

1. Discover live test files directly from the checked-out commit: `sorted(p.as_posix() for p in Path("tests").rglob("test_*.py"))` (failing closed if the set is empty or if `tests/` holds unexpected non-standard pytest files).
2. Partition into `serial_files` (present in `serial_only` and on disk) and `shardable_files` (all remaining live files). Deleted entries in the manifest are ignored for execution and warned in the step summary.
3. For each file `f` in `shardable_files`, assign weight `w(f) = file_weights_s[f]` if present and finite `> 0`, else `default_weight_s`. Log every unknown file in the summary so newly added heavy files are visible for the next refresh.
4. Sort `shardable_files` by key `(-w(f), f)` (Longest Processing Time first, lexicographic path tie-break).
5. Initialize `N` shards (`0..N-1`; benchmark compares `N = 2` and `N = 4`). Place each file into the shard minimizing `(total_weight_s, file_count, shard_index)`.
6. If `serial_files` is non-empty, assign them to a dedicated `serial` leg (or pin them all to shard `0` and add their weight before step 5 when intra-runner parallelism is absent — **preferred** while each shard runs a single pytest process on its own VM, since separate VMs already eliminate cross-file OS contention).
7. Emit a compact JSON matrix + per-shard file-list artifact (so long argument lists never exceed shell/output size limits) and record the exact `expected_shards` list (e.g., `["0", "1", "2", "3"]`) plus SHA-256 digest of the plan.

**Skew check:** LPT cannot split an individual file. If one file alone exceeds `total_weight / N` (e.g., >15 min on a 4-shard ~60 min suite), the planner flags it in the summary as a candidate for manual module split (not automatic test-case hashing).

### C. Unknown files and parity invariants

To guarantee **no file or test silently disappears**:
- Every live file under `tests/` matching `test_*.py` must appear in **exactly one** shard plan (`disjoint` and `exhaustive`).
- After each shard finishes, upload a compact receipt JSON containing `sha`, `run_id`, `run_attempt`, `shard_id`, `expected_file_count`, `executed_file_count`, `collected_node_ids_sha256` (or gzipped sorted node-ID list during benchmark), `outcome_counts` (executed passed/failed/error, collection-only skipped, subtests separately), and pytest exit code.
- If a file was renamed/added and pytest collects 0 tests unexpectedly, or exits code 5 (`no tests collected`), fail that shard instead of treating it as green.
- Shadow selective CI (`ADE_CI_SHADOW_ENABLED`, see [ci-shadow-predictor.md](ci-shadow-predictor.md)) assumes a single full collection; keep it scoped to the serial fallback mode until a shard-aware adapter is explicitly designed.

### D. Serial-only classification

Because each matrix shard runs on an **isolated GitHub-hosted VM**, cross-shard collisions on `/tmp`, loopback ports, env vars, or files cannot occur. Therefore `serial_only` starts empty for pure multi-VM file sharding, and is reserved for:
- Files discovered during the benchmark to require specific cross-file side effects or ordering (fix the coupling instead if cheap, and document every entry with a reason and tracking issue).
- Files sensitive to concurrent CPU load if a future hybrid option mixes `-n 2` inside a shard.

### E. Duration refresh mechanism

- A scheduled or manually dispatched workflow (e.g., weekly on `master`, **never** triggered on untrusted PRs) runs or consumes a serial/sharded full run's JUnit XML / pytest duration JSON (`--durations=0` or a tiny `pytest_runtest_makereport` plugin summing `setup + call + teardown` per file by raw node ID).
- A standalone helper computes updated `file_weights_s` and opens a **normal reviewable PR** (or artifact for operator commit) only when drift exceeds a threshold (e.g., predicted max/min shard skew > 15% or > 10 unknown files). No auto-push to protected `master`.
- If the manifest file is temporarily missing or corrupt, the planner falls back cleanly to uniform `default_weight_s` (still exhaustive, deterministic, and fail-closed on empty discovery) or forces serial mode via repository variable.

---

## IV. Aggregate gate

### A. Verified GitHub Actions matrix and required-check semantics

From official GitHub documentation opened for this proposal:

1. **Name format ignores matrix/workflow/trigger context:** Required status checks match exact check names (`<job name>` for workflow jobs; `<job name> / <reusable job name>` for reusable workflows) and *"do not take workflow, matrix, or event trigger types into account"* ([Troubleshooting rules](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/troubleshooting-rules)). Requiring individual matrix names like `pytest-shard (0)` breaks whenever shard count changes, and a matrix leg that is never created either is not required or blocks forever as expected.
2. **Skipped / neutral report as Success:** *"A job that is skipped will report its status as 'Success'. It will not prevent a pull request from merging, even if it is a required check"* ([Status checks](https://docs.github.com/en/pull-requests/reference/status-checks)).
3. **Dependent job skipped on upstream failure:** When a required check depends (`needs:`) on a failed job without overriding the default `success()` condition, *"the dependent job is skipped and may not block merging"*; GitHub explicitly directs: *"Use `always()` with `needs` for required checks that depend on other jobs"* ([Troubleshooting required status checks](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks)).
4. **`always()` vs `!cancelled()`:** GitHub's [expressions reference](https://docs.github.com/en/actions/reference/workflows-and-actions/expressions) cautions against `always()` on long runner-bound steps like source checkouts (which can hang when a run is cancelled), recommending `!cancelled()` for cleanup. For the lightweight **aggregate gate job** itself, however, `if: always()` *is* required so that a cancelled shard (timeout or manual cancel) still causes the gate to evaluate and report `failure` rather than skipping green. Keep the gate job short (`timeout-minutes: 5`) with no repo checkout.
5. **Matrix `fail-fast`:** Default `strategy.fail-fast` is `true`, cancelling all sibling in-progress/queued matrix jobs on the first failure ([Running variations of jobs in a workflow](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/run-job-variations)). Set `fail-fast: false` so every shard finishes and surfaces all failures in one ~15–20 min CI cycle instead of hiding shard 3's failure behind shard 1.
6. **Workflow-level skipping / ineligible events:** Path/branch filters that skip the whole workflow leave required checks stuck in `Pending` ([Troubleshooting required status checks](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks)). Checks created by `workflow_dispatch` are not evaluated for PR rulesets (only `push`, `pull_request`, `pull_request_review`, `pull_request_target`, `deployment`, `deployment_status`, and `merge_group` for merge queues). Keep the existing in-job [pytest-suite-needed.sh](../.github/scripts/pytest-suite-needed.sh) short-circuit inside `plan` rather than workflow-level `paths-ignore`.
7. **Partial reruns carry forward outputs:** *"Jobs that aren't included keep their outputs from the previous attempt, which the newly run jobs can use"* ([Re-running workflows and jobs](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs)). For **benchmarking**, discard partial reruns completely. For **production CI**, the aggregate gate must treat `needs.shards.result` + artifact receipts from `GITHUB_RUN_ID` as a strict completeness check; if re-running a single failed shard via GitHub UI, note that sibling shards' artifacts remain valid on the same `GITHUB_RUN_ID` (from an earlier `run_attempt` of that exact `GITHUB_SHA`), so production mode should bind receipts to `(run_id, sha, shard_id)` and record each shard's `run_attempt` for auditability — while forbidding stale cross-run or cross-SHA receipts.

### B. Proposed `pytest-linux` aggregate gate (fenced YAML snippet only)

The job ID/name `pytest-linux` stays **identical** to today's required check in ruleset `27237596`, requiring zero ruleset edits. **Do not apply this YAML until the benchmark passes (Section V).**

```yaml
# Illustrative snippet ONLY — not active in .github/workflows/test.yml
jobs:
  pytest-plan:
    if: ${{ github.event.inputs.context_only != 'true' }}
    runs-on: ubuntu-latest
    timeout-minutes: 5
    outputs:
      needed: ${{ steps.plan.outputs.needed }}
      mode: ${{ steps.plan.outputs.mode }}           # 'skip' | 'serial' | 'sharded'
      expected_shards: ${{ steps.plan.outputs.expected_shards }}  # JSON array, e.g. '["0","1","2","3"]'
      manifest_sha256: ${{ steps.plan.outputs.manifest_sha256 }}
    steps:
      - uses: actions/checkout@v7
        with: { fetch-depth: 0 }
      - run: python3 bin/changelog-fold --check
      - run: bin/ade-paseo-plugins check --manifest config/paseo-plugins.toml
      - id: plan
        # Runs pytest-suite-needed.sh (or master push diff), builds LPT plan,
        # uploads shard-plan artifact, and outputs mode + expected_shards.
        run: echo "implemented in follow-up PR"

  pytest-shard:
    needs: pytest-plan
    if: ${{ needs.pytest-plan.result == 'success' && needs.pytest-plan.outputs.needed == 'true' }}
    runs-on: ubuntu-latest
    timeout-minutes: 35
    strategy:
      fail-fast: false
      matrix:
        shard: ${{ fromJSON(needs.pytest-plan.outputs.expected_shards) }}
    steps:
      # Checkout, setup-uv, GNU wrappers, Node 24, esbuild, download shard-plan,
      # run pytest on explicit shard file list, upload receipt-${{ matrix.shard }}.
      - run: echo "shard ${{ matrix.shard }}"

  pytest-linux:
    name: pytest-linux
    needs: [pytest-plan, pytest-shard]
    if: always() && github.event.inputs.context_only != 'true'
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - name: Verify complete shard or audited short-circuit outcome
        env:
          PLAN_RESULT: ${{ needs.pytest-plan.result }}
          PLAN_NEEDED: ${{ needs.pytest-plan.outputs.needed }}
          PLAN_MODE: ${{ needs.pytest-plan.outputs.mode }}
          EXPECTED_SHARDS: ${{ needs.pytest-plan.outputs.expected_shards }}
          SHARDS_RESULT: ${{ needs.pytest-shard.result }}
          EXPECT_SHA: ${{ github.sha }}
        run: |
          set -euo pipefail
          test "$PLAN_RESULT" = "success"
          if [ "$PLAN_MODE" = "skip" ] && [ "$PLAN_NEEDED" = "false" ] && [ "$SHARDS_RESULT" = "skipped" ]; then
            echo "Audited docs/low-risk short-circuit."
            exit 0
          fi
          test "$PLAN_NEEDED" = "true"
          test "$SHARDS_RESULT" = "success"
          # Follow-up PR: download receipt-* artifacts via actions/download-artifact,
          # verify exact set equality with EXPECTED_SHARDS, matching EXPECT_SHA and
          # run_id, zero duplicate/omitted test files, and exit_code == 0 for every shard.
```

> **Wait — subtle edge case:** On `workflow_dispatch` with `context_only: true`, `pytest-linux` today is skipped (not required on manual dispatches). On PR and `push` events, `context_only` is empty, so `pytest-linux` always evaluates. To make the gate even stricter against accidental `if:` skips, drop the `&& github.event.inputs.context_only != 'true'` guard if manual `context_only` runs are fine with skipping via an inner step.

---

## V. Benchmark protocol

Following [#1269](https://github.com/frdminc/djbclark-ade/issues/1269):

1. **Isolation from PR gates:** Dispatch from a dedicated manual benchmark branch/ref with **no open PR** so [gh-pr-wait](../bin/gh-pr-wait) and [ade-merge-ready](../bin/ade-merge-ready) never observe extra workflows on a merge candidate's SHA. Keep `tests` workflow untouched; use a separate `workflow_dispatch`-only benchmark workflow.
2. **Paired same-SHA arms:** Run all arms against the **exact same 40-hex SHA**, matching runner image (`ubuntu-latest` — log `ImageVersion` from runner env), Python, `uv`, Node 24, and `esbuild` versions:
   - **Control:** serial single-runner `pytest tests/ -q` (plus per-test duration plugin + canonical collection manifest).
   - **Arm B:** pinned `pytest-xdist -n 2 --dist loadfile` on one `ubuntu-latest` runner.
   - **Arm C:** 2 isolated file shards (LPT from the serial control's durations).
   - **Arm D:** 4 isolated file shards (LPT from the serial control's durations).
3. **Sample size and attempt hygiene:** Run **>= 5 paired full rounds** per arm across different hours of the day (nearest-rank p90 on n=5 equals the worst run; n=10 gives a stabler p90 — record exact `n`). Never mix partial reruns (`gh run rerun --failed`); every sample must be a fresh full dispatch (`run_attempt == 1` or full rerun logged as a separate run).
4. **Data captured per run:** SHA, runner image version, tool versions, `run_id`, `run_attempt`, per-job `job_id`, `queue_s`, `pre_pytest_s`, `pytest_s`, `post_s`, raw pytest node IDs collected and executed (gzipped artifact), `setup + call + teardown` durations per node ID, executed pass/fail/error outcomes, collection-only skips, and subtest outcomes reported **separately** (never inferred from JUnit name strings or bare totals).

### Metrics table template (to be populated during benchmark — no values fabricated)

| Arm | n (full) | Queue p50/p90 | Wall p50/p90 (queue-incl.) | Slowest shard p50/p90 | Total runner-min p50/sum | Parity vs serial | New flake sigs |
| --- | ---: | --- | --- | --- | --- | --- | ---: |
| Serial control | TBD | TBD | TBD | N/A | TBD | Baseline (100% ref) | Baseline |
| `xdist -n 2 --dist loadfile` | TBD | TBD | TBD | N/A | TBD | TBD | TBD |
| 2-shard LPT | TBD | TBD | TBD | TBD | TBD | TBD | TBD |
| 4-shard LPT | TBD | TBD | TBD | TBD | TBD | TBD | TBD |

### Decision rule

Adopt a candidate arm **only if all four hold**:
1. **Speedup:** queue-inclusive end-to-end **p90 improves >= 30%** vs the paired same-SHA serial control (e.g., from ~57 m to <= ~40 m if the serial baseline holds).
2. **Exact parity:** union of collected and executed raw pytest node IDs matches the canonical serial manifest with **zero unexplained omissions and zero duplicates**, and separate skip/subtest counts reconcile.
3. **Reliability:** zero new flake signatures absent in the serial control (investigate every extra failure root cause before adoption).
4. **Capacity acceptability:** report the runner-minute overhead and peak org-slot concurrency tradeoff against the 20-slot GitHub Free cap (Section VI). If queues or flakes erase the gain, **drop sharding** and prioritize selective CI ([#1268](https://github.com/frdminc/djbclark-ade/issues/1268)) and test-runtime trimming instead.

---

## VI. Risks and mitigations

| Risk | Evidence / Constraint | Mitigation |
| --- | --- | --- |
| **Queue saturation (20-slot cap)** | Standard GitHub-hosted Free plan allows **20 concurrent jobs** org-wide ([Actions limits](https://docs.github.com/en/actions/reference/limits)); Dec 18 burst hit **13.8 m p50 / 79.2 m p90 / 98.2 m max** queue ([ci-usage.md](ci-usage.md)). Four shards × 5 active PRs fills all 20 slots and starves `context-policy`, `gitleaks`, and `adversary-marker`. | Cut redundant run volume first (see [ci-usage.md](ci-usage.md)); start with `N=2` or `N=4` gated by `ADE_CI_SHARDS_ENABLED`; keep `max-parallel` configurable as a throttle without changing shard count or manifest; monitor `queue_s` alongside execution time. |
| **Cache eviction & contention** | Default repo cache limit is **10 GB** with 200 uploads/min / 1,500 downloads/min ([Actions limits](https://docs.github.com/en/actions/reference/limits)). N shards multiply concurrent cache downloads and risk redundant uploads on lock/dep changes. | Keep shared key from `astral-sh/setup-uv` (no per-shard key suffix); warm cache only on `master` push if contention appears; `setup-uv` currently completes in **1–4 s** measured, so avoid adding extra pip/apt/esbuild caches unless cold misses grow. |
| **Fixture / temp-dir collisions** | [tests/conftest.py](../tests/conftest.py) isolates `ADE_SCHED_*`, `RELAY_LINKS_FILE`, `ADE_FRONTIER_RESERVATIONS`, `AUTORENAME_STATE_DIR`, `ADE_COORD_ENROLLMENT_MARKER`, and `TMPDIR`; however, `tests/` still contains 463 raw `/tmp/` string matches. | Multi-VM file shards give **complete OS isolation** across shards (zero cross-shard collisions). Only intra-VM `xdist` exposes shared `/tmp` races — audit any hard-coded paths before ever adopting `xdist`. |
| **Port claims** | Quick `rg` scan of `tests/` shows ephemeral `("127.0.0.1", 0)` binds and temp-dir Unix sockets in sampled servers, plus mock URL strings (`7263`, `19999`, `4222`). | Separate VMs isolate loopback namespaces completely. Audit fixed-port binds only if running multi-worker `xdist` on a single VM. |
| **Flakes & partial-rerun masking** | Two `full_failure` runs in Dec 19 passed on attempt 2 (e.g., #1671 fixed a 1-in-16 flake). Running more jobs increases per-job infra failure exposure even when total test executions stay constant, and partial reruns mix attempts. | Use `fail-fast: false`; never auto-retry failing shards inside the workflow; track flake rate per shard/file; distinguish `infra_not_acquired` via `bin/gh_pr_infra.py` ([ci-resources](../skills/ci-resources/SKILL.md)). |
| **Runner-minute cost** | Free on public repos today ([GitHub-hosted runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)), **but** WarpBuild fallback (`warp-ubuntu-2404-x64-4x`, $0.008/min, $10/mo org cap in [ci-runners.md](ci-runners.md)) or private-repo reuse bills whole-minute rounded per shard: e.g., **4 × ~0.4 m** (~1.6 min **estimated**) setup + rounding (~2–4 min extra/run, **assumed**). | Keep shards on free GitHub-hosted `ubuntu-latest` (public); do **not** route full fan-out to WarpBuild without operator spend approval and whole-minute estimate (`config/ci-capacity.toml`). Note that `pytest-plan` + `pytest-linux` aggregator add 2 tiny (~0.2–1 m) jobs per run. |
| **Missing/stale manifest or silent test drops** | Tests grew from 286 to 365 files in 16 days (+28%); stale manifests skew balance, and brittle filters could drop files silently. | Dynamic live discovery + `default_weight_s` fallback + exhaustive/disjoint assertions in planner and aggregator + scheduled weekly refresh PR. |
| **Large single-file skew** | Top file held ~15% of cases on 2026-12-03; actual runtime skew is unmeasured. | Benchmark measures real per-file seconds; flag any file whose weight exceeds `total / N` for manual split in a separate PR. |

---

## VII. Rollout and rollback in small PRs

| Step | PR scope | Reversible unit / exit check |
| --- | --- | --- |
| 1 | **Design proposal & timing study** (this PR) | Doc-only; `changelog-fold --check` and link checks pass |
| 2 | **Manifest schema, LPT planner, and receipt verifier** (new script under `.github/scripts/` or `bin/` + unit tests) | Pure CLI + fixtures testing LPT tie-breaks, unknown files, empty discovery, duplicate/omitted receipts, and `serial_only` |
| 3 | **Manual-only benchmark workflow** (dispatched on non-PR ref; no edits to `test.yml`) | Zero impact on PR checks or `gh-pr-wait`; captures node IDs + per-test timings + runner image version |
| 4 | **Baseline & paired benchmark execution** | Publish sanitized metrics table (Section V) on #1269; apply >= 30% p90 + parity decision rule before proceeding |
| 5 | **Opt-in sharded path in `test.yml`** (gated by repo var `ADE_CI_SHARDS_ENABLED`, **default `false`/serial**, plus aggregate fixture tests) | Verifies `pytest-linux` stays green under skip, serial, pass, shard-fail, shard-cancel, and missing-receipt fixtures with ruleset `27237596` unchanged |
| 6 | **Flip default to winning shard count** (after clean PR trials and queue check) | Monitor 7 days of `queue_s`, wall p50/p90, flake rate, and `adversary-marker` handoff; update [ci-notes.md](ci-notes.md) |
| 7 | **Scheduled duration refresh PR workflow** | Weekly read-only report opening a reviewable PR when skew > 15% or > 10 unknown files |

### Rollback

- **Immediate (< 1 min, no commit):** Set repository variable `ADE_CI_SHARDS_ENABLED=false` (if wired in step 5). `pytest-plan` emits `mode=serial`, `expected_shards=["0"]`, and the single runner executes `pytest tests/ -q` unchanged.
- **Permanent:** Revert the step-6 PR (restoring the single `pytest-linux` job directly). Because the required check name `pytest-linux` never changes throughout rollout, **no GitHub ruleset edit is needed on rollout or rollback**.

---

## References and docs checked (2026-12-19)

- **Repository issues & docs:** [#1269](https://github.com/frdminc/djbclark-ade/issues/1269), [#1270](https://github.com/frdminc/djbclark-ade/issues/1270), [#1268](https://github.com/frdminc/djbclark-ade/issues/1268), [ci-notes.md](ci-notes.md), [ci-runners.md](ci-runners.md), [ci-usage.md](ci-usage.md), [ci-shadow-predictor.md](ci-shadow-predictor.md), [test.yml](../.github/workflows/test.yml), [pytest-suite-needed.sh](../.github/scripts/pytest-suite-needed.sh), [tests/conftest.py](../tests/conftest.py), [skills/ci-resources/SKILL.md](../skills/ci-resources/SKILL.md).
- **Prior art opened:**
  - `pytest-xdist` distribution modes: <https://pytest-xdist.readthedocs.io/en/stable/distribution.html>
  - `pytest-split`: <https://github.com/jerry-git/pytest-split>
  - `pytest-shard`: <https://github.com/AdamGleave/pytest-shard>
- **GitHub official documentation opened:**
  - Status checks: <https://docs.github.com/en/pull-requests/reference/status-checks>
  - Troubleshooting required status checks: <https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks>
  - Troubleshooting rules (ruleset check name matching): <https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/troubleshooting-rules>
  - Running variations of jobs in a workflow (matrix / `fail-fast` / `max-parallel`): <https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/run-job-variations>
  - Expressions (`always()` / `!cancelled()`): <https://docs.github.com/en/actions/reference/workflows-and-actions/expressions>
  - Re-running workflows and jobs (output carry-forward): <https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs>
  - Actions limits (20 concurrent jobs Free, 10 GB cache, upload/download limits): <https://docs.github.com/en/actions/reference/limits>
  - GitHub-hosted runners reference (4 vCPU / 16 GB public `ubuntu-latest`): <https://docs.github.com/en/actions/reference/runners/github-hosted-runners>
