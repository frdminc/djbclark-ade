# CI notes (Tests workflow)

Timing snapshot **2026-11-09** (measured on `pytest-linux` for PR #324 / run 42653623753 and the follow-up green run 42654543342).

## A. What runs

| Job | When | Role |
|---|---|---|
| `pytest-linux` | Every PR and push to `master`, every six hours on `master` (at minute 17 UTC), and manual dispatch unless `context_only` is set | Required PR check. The full suite runs according to the rules below. |
| `pytest` (macOS) | Manual `workflow_dispatch` with `macos: true` and `context_only: false` | Same suite on `macos-latest` |
| `context-policy` | Every Tests run | Focused Go/context/instruction-lint + `ade-roster` generation (~15 s) |
| `adversary-marker` | Separate workflow | Required merge gate; do not weaken |

On PRs, the prose-only rule in section C still applies. On pushes to `master`, the full suite runs if the
push changes `.github/**`, `bin/adversary_marker.py`, `bin/ade_sign.py`, `lib/ade-sign/**`,
`lib/ade-coord/**`, `claude/hooks/**`, or `libexec/**`, or if Git cannot compare the push
endpoints. Each pushed commit gets its own concurrency group so a later low-risk push cannot replace
a queued high-risk run. Scheduled runs and dispatches without `context_only` run the full Linux suite.

## B. Why `pytest-linux` is ~11 minutes

Measured on a green install PR (2026-11-09):

1. Checkout + `setup-uv` + GNU wrappers + Node 24: **~5 s**
2. `uv run --with pytest … python -m pytest tests/ -q`: **~643 s** (**6103 passed**, 19 skipped, 1375 subtests)

So the cost is the suite size, not dependency install. `astral-sh/setup-uv` already caches; adding pip/apt caches would not move the needle.

Local contrast: `tests/test_ade_install.py` alone is ~1 s. The full tree is ~87 files / ~6k tests.

## C. Options ranked (impact / risk)

1. **Prose/docs short-circuit inside `pytest-linux`** (implemented; expanded 2026-11-10): if every path changed by a PR is under `CHANGELOG.md`, `changelog.d/**`, `docs/**`, or is one of `AGENTS.md` / `CLAUDE.md` / `GEMINI.md` / `README.md` / `LICENSE`, skip the suite but still post a successful `pytest-linux` check. Saves ~11 min on those PRs. Does **not** change branch-protection required checks. `context-policy` (instruction-lint, roster) still runs. Script: `.github/scripts/pytest-suite-needed.sh`. Any `bin/`, `tests/`, `.github/workflows/`, `config/`, or `skills/` change still forces the full suite.
2. **`pytest-xdist` (`-n auto`)** — high impact on every **code** PR (could cut wall time several× on 2–4 vCPUs), medium risk (shared temp dirs / subprocess races). **Local proof 2026-11-09** (cloud Linux worktree, `uv run … pytest -n auto tests/`): **6043 passed**, 19 skipped, 1375 subtests, **63 failed** in **613.6 s** wall. Sample failures (`test_ade_git_hooks`, `test_wait_file`, `test_deadline_wrappers[dispatch]`) also fail **serially** in the same environment, so they match container baseline noise (PLAN I5), not a clear xdist-only regression. **Do not flip required CI to `-n auto` until a GitHub Actions trial on `ubuntu-latest` is green** (compare failure set to a serial CI run on the same head).
3. **Workflow-level `paths-ignore`** — skips the whole Tests workflow (including `context-policy`). Missing required checks then need a waiver/ruleset change (see closed PR #118). Prefer (1) unless the operator wants a ruleset edit.
4. **Split fast required job vs slow full suite** — needs ruleset approval to demote `pytest-linux`. Lead can already run focused `bin/pytest tests/test_….py` locally; protection still requires the full job today.
5. **Caching / fewer redundant jobs** — low impact here (setup already ~5 s; macOS already off by default).

## D. Practice while CI is slow

Draft the next path-disjoint unit while `pytest-linux` runs (CI-overlap). Do not dual-write shared `config/ade.toml` / `bin/ade_install.py` across parallel PRs. Prefer focused local pytest for the touched module; full CI remains the merge gate.

## Published roster (2026-11-12)

README links to `ROSTER.md` on the dedicated `generated-roster` branch. `roster.yml` runs on every
master push, on a daily recovery schedule, or by manual dispatch on master. It checks out master only,
generates from tracked source with immutable source-commit links, and publishes only that document.
The job has contents-write permission; it never consumes PR artifacts, checks out a PR head, or writes
to a PR branch. PR Tests keep read-only permissions and check generation without comparing stored rows.
The strict `ade-roster --check` / `--write` interface remains for legacy embedded documents.

The first successful run after this change merges creates the publication branch. Publication failures
appear in the linked workflow; a daily scheduled run retries even if no new merge occurs. Concurrency
serializes publishers, and each run checks out the current master rather than its older event SHA.
`ade-release-ready` checks generation using its trusted helper, matching context-policy.
