# Research: Improving Testing in `djbclark-ade` (LLM Loops, Mutation/Coverage-Driven Tools, and PR Test Bots)

**Snapshot date:** 2026-12-18
**Issue:** [#1320](https://github.com/frdminc/djbclark-ade/issues/1320)
**Status:** Research report only — zero code, workflow, or configuration mutations in this PR.

---

## I. Executive Summary & Concrete Recommendation

`djbclark-ade` already has a large, heavily exercised test suite (`345` `tests/test_*.py` files, `10,120` `def test_` definitions, ~21k collected pytest items with parametrization), strict correctness linting ([lint-gate.md](lint-gate.md)), and an adversarial security review loop ([code-review.md](code-review.md)). However, two structural facts govern every testing investment here as of 2026-12-18:

1. **CI headroom is nearly exhausted:** `pytest-linux` runs serially on `ubuntu-latest` and currently takes **37m41s–44m41s** against a `timeout-minutes: 60` cap (`.github/workflows/test.yml`; verified on `master` run `50224730394` on 2026-12-18). Adding automated test generation or full-suite mutation/coverage overhead to the required PR check without first parallelizing or sharding `pytest-linux` will push CI over its 60-minute limit.
2. **80.6% of test files (`278/345`) invoke `subprocess`, and `148` Python CLI entrypoints under `bin/` are extensionless scripts** (alongside `120` importable `bin/*.py` modules, `9` `lib/*.py`, and `25` `claude/hooks/*.py`). Naive in-process coverage (`pytest --cov` without subprocess hooks) and in-process trampoline mutators (`mutmut` v3 / `pytest-gremlins`) silently miss code executed in child processes or extensionless scripts unless scoped to importable `.py` library modules or paired with subprocess measurement (`coverage.py`'s `patch = subprocess`).

### Recommendation Summary

**Do not** adopt standalone third-party PR test-writing bots (CodeRabbit Finishing Touches), unmaintained open-source wrappers (`qodo-cover`, EOL 2025-06-15), or Kolo (which **removed test generation in v3.0.0 on 2026-04-09**). Instead, adopt a **four-layer, diff-scoped, ADE-native testing stack** in this exact order:

| Priority | Investment | Placement | Why It Fits ADE |
|---|---|---|---|
| **P0 (Prerequisite)** | **Unblock CI wall-clock headroom:** trial `pytest-xdist` (`-n auto`) and/or `pytest-split` matrix sharding on `ubuntu-latest` | CI (`test.yml`, keeping required `pytest-linux` status) | Cuts ~38–45 min serial runs before adding any generated tests or coverage passes |
| **P1 (Immediate, $0 LLM)** | **Diff-scoped line/branch coverage:** `coverage.py` 7.11+ (`COVERAGE_CORE=sysmon`, `patch = subprocess`) + `diff-cover` on changed files | Local focused runs (`bgrun`) + advisory PR check | Exposes untested lines/branches in every agent PR in seconds without slowing the full 21k suite |
| **P2 (High-ROI Security/Parser Hardening)** | **Property-based & stateful testing (`Hypothesis`) + scoped mutation testing (`mutmut` v3 on importable `.py` modules; `cargo-mutants --in-diff` on Rust ops repos)** | Local focused slice (`bgrun`, serial mutants) + scheduled/manual CI batch | Targets ADE's highest-risk fail-closed parsers, gates, canonicalizers, and state machines where example tests miss edge cases |
| **P3 (Bounded Pilot)** | **ADE-native filtered LLM test-hardening loop (TestGen-LLM + Meta ACH pattern):** reuse existing Paseo workers + deterministic harness gate ([ade-verifycmd.md](ade-verifycmd.md)) to generate regression/mutant-killing tests against **specs and surviving mutants**, discarding anything that fails to run, flakes across repeats, fails `ade-lint`, or adds zero diff-coverage/mutant kills | Local worker slice (inside claimed worktree, explicit-path fakes, `conftest.py` isolation) | Zero new SaaS/API custody, zero `head_pusher_check` conflict, respects `bgrun` and ADE trust boundaries |

### Candidate Tool Verdict Matrix (2026-12-18)

| Candidate | Category | Verified Status (2026-12-18) | ADE Verdict |
|---|---|---|---|
| **Meta TestGen-LLM / ACH pattern** (ADE-native loop) | Filtered coverage- & mutation-guided LLM loop | Proven at industrial scale (73% acceptance in both FSE '24 & FSE '25 papers)<sup>[1](#R01)[2](#R02)</sup> | **Adopt pattern (P3)** using existing ADE workers + deterministic `verifyCmd`-style filter |
| **`coverage.py` (`sysmon` + `patch = subprocess`) + `diff-cover`** | Coverage-driven diff gate | Active (`coverage.py` 7.18, `diff-cover` supports `--branch-coverage`)<sup>[10](#R10)[11](#R11)</sup> | **Adopt first (P1)** — highest signal-to-cost ratio |
| **`Hypothesis`** (PBT + `RuleBasedStateMachine`) | Property-based / differential testing | Active (MPL-2.0, v6.174+, shrinking + replay DB + Ghostwriter)<sup>[13](#R13)</sup> | **Adopt (P2)** for parsers, security gates, JCS signing, and state machines |
| **`mutmut` v3.x** | Python mutation testing | Active (v3.5+, AST trampolines, `sys.monitoring` line mapping, `forkserver`)<sup>[6](#R06)</sup> | **Pilot (P2)** on importable `.py` modules (`bin/*.py`, `lib/ade_lint/`, `claude/hooks/`) — serial/CI-scoped |
| **`pytest-gremlins`** | Python mutation testing (pytest plugin) | Active (v1.3–1.5+ in 2026, mutation switching + caching; younger ecosystem)<sup>[7](#R07)</sup> | **Watch / secondary benchmark** against `mutmut` v3 on one `.py` module |
| **`cosmic-ray`** | Python mutation testing | Active (file-based mutants, SQLite DB, arbitrary test command / distributed)<sup>[8](#R08)</sup> | **Fallback only** for `subprocess`-only targets where in-process trampolines cannot reach child processes |
| **`cargo-mutants`** / **`StrykerJS`** / **`gremlins` (Go)** | Ops-repo & JS/TS mutation testing | Active (`cargo-mutants --in-diff`; `StrykerJS` incremental; Go `gremlins --diff`)<sup>[14](#R14)[15](#R15)[16](#R16)</sup> | **Adopt per-language** in Rust (`sudo-secretspec`), JS/TS (`lib/ade-sign/`, `lib/ade-coord/`), and Go ops repos |
| **CoverUp** (UMass PLASMA) | Python coverage-guided LLM generator | Active research tool (`arXiv:2403.16218`, rev. 2025)<sup>[3](#R03)</sup> | **Reference design only** — regression-only; auto-repair risks enshrining bugs<sup>[4](#R04)</sup>; ADE workers already own tool-calling loops |
| **CodeRabbit Unit Test Generation** (Finishing Touches) | PR test-generation bot | Requires **Team Plan** + Agent credits; opens separate PR or pushes commit<sup>[17](#R17)[18](#R18)</sup> | **Do not adopt** — breaks `head_pusher_check` owner trust path, burns slow CI minutes, paid credits, bot output is untrusted data |
| **Qodo Cover (`qodo-ai/qodo-cover`)** | Open-source TestGen-LLM wrapper | **EOL / unmaintained since 2025-06-15** (AGPL-3.0, commit `adcf55b`)<sup>[5](#R05)</sup> | **Reject** — unmaintained; do not fork when ADE already has worker orchestration |
| **Kolo (`kolo.app`)** | Formerly Django test generator; now Python tracer | **Removed all test generation in v3.0.0 (2026-04-09)**; now a Rust/`sys.monitoring` text tracer<sup>[19](#R19)</sup> | **Reject for test generation** — stale 2024 Reddit reference; optional debugging tracer only (not needed for ADE) |
| **Diffblue Cover / EvoSuite / Randoop / Pynguin** | Non-LLM SBST / RL generators | Diffblue/EvoSuite/Randoop are JVM-only<sup>[20](#R20)</sup>; Pynguin is a Python research prototype struggling with dynamic/subprocess code<sup>[21](#R21)</sup> | **Reject** — wrong language or architecture mismatch |

---

## II. Verification of Issue #1320's Unverified Background Notes

Issue #1320 explicitly marked its pasted background notes as unverified. Checking every primary source on 2026-12-18 surfaced four critical corrections:

1. **Kolo (`kolo.app`) no longer generates tests:** The pasted 2024 Reddit `r/django` recommendation is obsolete. In **Kolo v3.0.0 (2026-04-09)**, Kolo removed `generate-test`, `/_kolo/api/generate-test/`, the VS Code/web "Generate test" UI, `test_generation` config, and `plan_hook`/`step_hook`, pivoting exclusively to runtime execution tracing emitted as searchable text files (`.kolo/traces/*.txt`, `.kolo/kolo.txt`) and an MCP server (`kolo mcp`)<sup>[19](#R19)</sup>. Even before v3, test generation was Django-specific (HTTP middleware + SQL query inversion).
2. **Qodo Cover (`qodo-ai/qodo-cover`, formerly Cover-Agent) is EOL:** Often cited as the open-source implementation of Meta's TestGen-LLM, the repository added an explicit EOL notice on **2025-06-15** (*"This repository is no longer maintained. Please fork it if you wish to continue development"*, last release `0.3.10`, AGPL-3.0)<sup>[5](#R05)</sup>.
3. **CodeRabbit unit-test generation is Team Plan + Agent-credit gated and App-pushed:** CodeRabbit's `Finishing Touches` unit-test generator is not part of free/Essentials review; it requires the **Team Plan**, consumes Agent credits after eligible free first turns, and delivers output either by opening a separate bot PR or pushing a commit to the PR branch<sup>[17](#R17)[18](#R18)</sup>. In `djbclark-ade`, any bot-pushed head breaks `head_pusher_check` in `bin/adversary_marker.py` ([code-review.md](code-review.md) rule 1).
4. **The ACM reference (`10.1145/3802827`) and Meta's follow-on work:** `10.1145/3802827` is Gao et al., *"Enhancing Automated Unit Test Generation with Large Language Models: A Systematic Literature Review"* (ACM TOSEM, August 2026)<sup>[22](#R22)</sup>, confirming that weak test oracles, cross-file dependencies, and test-suite evolution remain the core unsolved bottlenecks. Meanwhile, Meta itself moved beyond coverage-only `TestGen-LLM` (`2402.09171`, 2024)<sup>[1](#R01)</sup> to **ACH** (`2501.12862`, FSE Companion 2025)<sup>[2](#R02)</sup>, which uses **mutation-guided** LLM test generation specifically to close the assertion-strength gap.

---

## III. `djbclark-ade` Testing Baseline (Verified 2026-12-18)

### A. Codebase & Language Inventory

Measured from `git ls-files` at `cloud/1320-research-testing` (base `ea903d9a`, 2026-12-18):

- **Total tracked files:** `2,154` (including `529` under `docs/`, `493` under `changelog.d/`, `389` under `tests/`, `281` under `bin/`, `99` under `skills/`, `85` under `plugins/`, `55` under `config/`, `43` under `lib/`, `31` under `claude/`, `31` under `.github/`).
- **Python (primary language):** `324` non-test Python files/scripts:
  - `120` importable `bin/*.py` modules
  - `148` extensionless Python CLI scripts in `bin/` (e.g., `bin/ade-worker-run`, `bin/load-watch`, `bin/ade-update`, `bin/ade-gh-guard`)
  - `9` `lib/*.py` modules (primarily `lib/ade_lint/`)
  - `25` `claude/hooks/*.py` hook scripts (e.g., `adversary_marker_gate.py`, `bash_habits_gate.py`, `secret_read_gate.py`)
  - Plus `22` other Python helper/tool files across the tree.
- **JavaScript / TypeScript (`107` tracked files):** `lib/ade-sign/` (tested via `/usr/bin/node --test lib/ade-sign/test/ade_sign.test.js`), `lib/ade-coord/daemon.js`, `pi-extensions/`, `plugins/`, and `tests/pi_dynamic_extension.mjs`.
- **Shell (`10` scripts)** and **Swift (`6` files)** (macOS GUI-hog dialog; checked by `bin/ade-lint --lang swift` where `swiftc`/`swiftlint` exist).
- **Adjacent ops & org repos (Open Item 1):** [config/ci-capacity.toml](../config/ci-capacity.toml) and [docs/lint-gate.md](lint-gate.md) show the broader `frdminc` / ops ecosystem adds **Rust** (e.g., `frdminc/sudo-secretspec` with Cargo + macOS/Swift SDK workflows), **Nix/Shell** (`~/ops/*`), **TypeScript/Node** (Paseo & Pi plugins), and **Go** (forked CLI tools).

### B. Test Suite Scale, Subprocess Shape, and Isolation Guarantees

- **Pytest suite size:** `345` `tests/test_*.py` files totaling `198,661` lines and `10,120` `def test_` definitions (~21,000 collected items after parametrization, per `.github/workflows/test.yml` line 65).
- **Subprocess dominance:** **`278` of `345` (`80.6%`)** test files reference `subprocess`, exercising CLI entrypoints and hooks end-to-end.
- **Strict host-isolation fixtures (`tests/conftest.py`):** Unconditionally redirects 15+ environment variables (`ADE_SCHED_*`, `ADE_SELF_SESSION_STATE`, `ADE_NO_REPORT_DIR`, `ADE_FLEET_ENABLED=0`, `ROUTE_AGENT_*`, `RELAY_LINKS_FILE`, `DEADLINE_NAME`, `LW_ADMIT_LOG=off`, `ADE_COORD_CONFIG`, etc.) into throwaway temp dirs and pins `umask(0o022)` so no test touches live launchd/systemd, Paseo, NATS, or `~/.claude` state.
- **Explicit-path fakes rule ([code-review.md](code-review.md) rule 2):** Tests must inject fake binaries via explicit binary-path flags/env vars or absolute paths — **never** by prepending a temp dir to `PATH` ahead of `libexec/agent-bin` (which masks installed `ade-git-guard`/`ade-gh-guard`/`ade-paseo-guard` shims).
- **Existing ad-hoc mutation practice:** [dispatch-footer.md](dispatch-footer.md) rules 16 and 28 confirm that `adversary` reviewers already run manual mutation probes on changed code — and already hit two real failure modes: (1) ~10 parallel test trees spawned outside `bgrun` drove load to 30 on 8 cores (2026-10-23), and (2) two adversaries collided on a shared `scratchpad/mut/out.log` (2026-11-21). Rule 16 therefore mandates: *"Mutation checks run one mutant after another, each under `timeout`, with `-k` of the new tests only."*

### C. CI Workflows, Runtime Trajectory, and Governance Constraints

From [`.github/workflows/test.yml`](../.github/workflows/test.yml), [ci-notes.md](ci-notes.md), and `master` run `50224730394` (2026-12-18):

| Job | Runner & Trigger | Measured Wall Time | What It Runs |
|---|---|---|---|
| `pytest-linux` (required) | `ubuntu-latest`, every PR and master push, six-hourly on master, and dispatch unless `context_only` ([suite rules](ci-notes.md#a-what-runs)) | **37m41s** (run `50224730394`, 2026-12-18); **44m41s** peak (2026-12-07); `timeout-minutes: 60` | `bin/changelog-fold --check`, `.github/scripts/pytest-suite-needed.sh` prose short-circuit, `node --test lib/ade-sign/test/ade_sign.test.js`, serial `uv run --with pytest --with pyyaml python -m pytest tests/ -q` |
| `pytest` (macOS) | `macos-latest`, manual dispatch with `macos: true` and `context_only: false` | 24–28 min (historical; `timeout-minutes: 45`) | Same serial pytest command after Homebrew GNU tools |
| `context-policy` (required) | `ubuntu-latest`, every Tests run | **1m39s** (run `50224730394`; `bin/ade-lint` = 1m15s) | Focused Go/context/instruction tests, `bin/instruction-lint`, `bin/ade-lint`, `bin/ade-roster`, `bin/ade-queue build --check`, `bin/ade-harden` observe-only |
| `adversary-marker` (required) | Separate workflow | Seconds | Verifies `djbclark` authorship + `head_pusher_check` (or live owner APPROVE marker on outside/App-pushed PRs); never executes PR code |

**Growth warning:** `pytest-linux` grew from ~6,103 tests in **10m43s** (2026-11-09, [ci-notes.md](ci-notes.md)) to ~21,000 tests in **37m41s–44m41s** (2026-12-07/18) — a **~3.5–4x wall-clock expansion in five weeks**, while `bin/pytest` still pins only `DEPS = ["pytest", "pyyaml"]` with no coverage, sharding, or parallelism.

### D. High-Churn Pilot Targets (30-Day Git History, 2026-11-18 to 2026-12-18)

Counting commits touching non-test code under `bin/`, `lib/`, and `claude/` over the last 30 days identifies clear high-leverage pilot candidates:

- **Importable Python modules (ideal for `diff-cover`, `mutmut` v3, and `Hypothesis`):** `bin/ade_self_session.py` (62 commits), `bin/route_agent.py` (38), `bin/ade_claims.py` (21), `claude/hooks/bash_habits_gate.py` (17), `bin/ade_coord.py` (16), `claude/hooks/context_size_nudge.py` (13), `bin/ade_send_guard.py` (12), `bin/ade_paseo_client.py` (12), `bin/ade_approval_window.py` (11), plus security-critical parsers `bin/adversary_marker.py`, `bin/ade_sign.py`, and `lib/ade_lint/lang_config.py`.
- **Extensionless CLI scripts (require `coverage.py` `patch = subprocess` or extracting pure logic into `.py` modules):** `bin/ade-worker-run` (29), `bin/load-watch` (28), `bin/ade-update` (23), `bin/skill-everywhere` (17), `bin/ade-self-session` (16), `bin/ade-pi-stuck` (10), `bin/ade-paseo-guard` (10).
- **JavaScript modules (candidate for `StrykerJS` / differential tests):** `lib/ade-coord/daemon.js` (14), `lib/ade-sign/`.

---

## IV. Evidence-Grounded Survey of Testing Improvement Approaches

### 1. Coverage- and Mutation-Guided Iterative LLM Test Loops

Rather than one-shot LLM test generation (which suffers from hallucinated imports, brittle mocks, and flaky assertions), modern industrial systems wrap generation inside **deterministic verification filters** ("Assured Offline LLMSE"):

- **Meta TestGen-LLM (`arXiv:2402.09171`, FSE 2024):**<sup>[1](#R01)</sup> Extends existing human-written unit test files by generating candidate tests and passing them through three strict filters: (1) builds cleanly, (2) passes reliably across repeated runs (filtering flakiness), and (3) strictly increases line coverage. On Instagram Reels & Stories, **75%** built, **57%** passed reliably, and **25%** increased coverage; across Instagram and Facebook test-a-thons, it improved 11.5% of target classes with a **73% engineer acceptance rate**.
- **Meta ACH — Automated Compliance Hardening (`arXiv:2501.12862`, FSE Companion 2025):**<sup>[2](#R02)</sup> Addresses the core limitation of coverage-only loops (covered lines can still have weak or vacuous assertions). Instead of brute-force syntactic mutation across every operator, ACH prompts an LLM to synthesize **targeted simulated faults** for a specific concern (e.g., privacy or security regressions), filters equivalent mutants with an LLM equivalence agent (`0.79` precision / `0.47` recall, rising to `0.95` / `0.96` with lightweight pre-processing), and generates tests specifically to **kill surviving mutants**. Applied to `10,795` Android Kotlin classes across 7 Meta platforms, ACH generated `9,095` mutants and `571` hardening tests with a **73% engineer acceptance rate** (36% directly addressing the target privacy concern, the remainder valued as general regression hardening).
- **CoverUp (UMass PLASMA, `arXiv:2403.16218`, rev. 2025):**<sup>[3](#R03)</sup> Python-native iterative coverage-guided LLM loop using `pytest` + coverage feedback + a tool function letting the LLM fetch missing file context on demand. Achieved **80% median per-module line+branch coverage vs 47% for CodaMosa**, and **90% vs 77% for MuTAP** on MuTAP's benchmark. Explicitly scoped to **regression test generation** (pinning existing behavior).
- **MuTAP (`arXiv:2308.16557`):**<sup>[23](#R23)</sup> Feeds surviving mutants back into LLM prompts to strengthen assertions (93.57% mutation score on synthetic buggy benchmarks), demonstrating the value of mutant feedback, though packaged as a research prototype rather than a production CLI.
- **Qodo Cover (`qodo-ai/qodo-cover`, formerly Cover-Agent):**<sup>[5](#R05)</sup> Open-source CLI implementing TestGen-LLM over Cobertura XML + LiteLLM. **EOL / unmaintained as of 2025-06-15** (AGPL-3.0). Do not adopt.

#### Critical Failure Modes Documented in 2024–2026 Literature

1. **The Passing-Oracle / Bug-Validation Trap (`arXiv:2412.14137`; IEEE Software Jan 2026, DOI `10.1109/MS.2025.3597574`):**<sup>[4](#R04)</sup> Mathews et al. evaluated coverage-guided LLM generators (Cover-Agent / CoverUp) on real human-written buggy code and proved a structural flaw: **any filter that keeps only tests passing on the current implementation — or "repairs" failing tests until they pass — systematically discards bug-revealing tests and enshrines bugs as passing assertions.** Gao et al.'s ACM TOSEM systematic review (August 2026, DOI `10.1145/3802827`)<sup>[22](#R22)</sup> reaches the same conclusion: weak oracles and specification mismatch are the primary failure modes of LLM unit-test generation.
   - *Implication for ADE:* Automated passing-filtered LLM loops are valid **only for regression hardening of already-verified behavior** or when anchored to an **independent specification** (e.g., `docs/*.md` contracts, JSON schemas in `config/*.schema.json`, fail-closed security invariants, or differential reference implementations). When an LLM-generated test *fails* on current code, a human or adversary must inspect whether it found a real bug before discarding or "fixing" the test.
2. **The Fixture Gap (`arXiv:2601.06615`, Jan 2026):**<sup>[24](#R24)</sup> Adding fixture-dependency diagnostics boosted CoverUp's suite pass rate by `8.51%` and branch coverage by `24.08%`. In `djbclark-ade`, fixture discipline is even stricter (`tests/conftest.py` isolation + explicit-path fakes + throwaway `HOME`), meaning generic external generators will repeatedly emit unsafe or non-compliant tests unless fed ADE's exact fixture conventions.

### 2. Mutation Testing Tools (Python and Adjacent Ops Languages)

Mutation testing injects small faults (e.g., `<` -> `<=`, `0` -> `1`, `break` -> `continue`, argument removal) into source code and measures whether the test suite catches them (*killed*) or misses them (*survived*). It directly measures **assertion quality**, closing the blind spot where 100% line coverage still lets bugs slip through.

#### Python Candidates

| Tool | Execution Model | Strengths | Limitations & ADE Caveats |
|---|---|---|---|
| **`mutmut` v3.x** (`boxed/mutmut`)<sup>[6](#R06)</sup> | AST trampolines written into `mutants/` + `sys.monitoring` line-level test selection (Python 3.12+) + `fork`/`forkserver`/`spawn` + git-aware cache | Actively maintained (v3.5+ in 2026); `mutate_only_covered_lines = true` avoids mutating uncovered lines; `forkserver` avoids inheriting dirty `conftest.py` state; auto-disables `setproctitle` on macOS (CoreFoundation fork-safety); supports `# pragma: no mutate` blocks and `only_mutate` / wildcard targeting (`mutmut run "mod.func*"`) | **Mutates `.py` functions in `source_paths` only** — skips module-level code and cannot mutate extensionless `bin/*` scripts; injects public trampoline names (`x_foo__mutmut_orig`) that trip `dir()`/`vars()` inspection tests unless filtered via `mutmut.is_mutmut_generated_name`; creates `mutants/` dir (must point `mutants_dir` to worktree-local gitignored/tmp path per rule 28); parallel forks must be bounded under `bgrun` |
| **`pytest-gremlins`** (`mikelane/pytest-gremlins`)<sup>[7](#R07)</sup> | Pytest plugin using single-pass in-memory AST **mutation switching** + coverage-guided selection + caching | Native `pytest --gremlins` ergonomics; author benchmarks report `3.73x` speedup over `mutmut` in parallel mode and `13.82x` with caching on small targets; supports GitHub Actions score ratcheting | Younger tool (2026 v1.3–1.5 series); sequential mode is ~`1.7x` slower due to subprocess isolation; same in-process `.py`-module boundary (does not cover extensionless `subprocess`-invoked scripts) |
| **`cosmic-ray`** (`sixty-north/cosmic-ray`)<sup>[8](#R08)</sup> | File/AST mutation coordinated via SQLite session DB; runs arbitrary test command per mutant; supports distributed workers | Works with **any** test command (including `subprocess`-based CLI tests against mutated `.py` files on disk); configurable operators; cross-platform | Heavier setup (`cosmic-ray.toml`, `init` + `exec` + `dump`); much slower per mutant locally than trampoline/switching tools unless distributed; best reserved for nightly/manual CI batch runs on subprocess-heavy `.py` modules |

#### Adjacent Languages (ADE + `frdminc` Ops Repos)

- **Rust (e.g., `frdminc/sudo-secretspec`):** **`cargo-mutants`** (`sourcefrog/cargo-mutants`, MIT)<sup>[14](#R14)</sup> is the gold standard. It supports `--in-diff pr.diff` to test only mutants overlapping a PR diff, built-in sharding, GitHub Actions annotations, and timeout protection. Its docs carry an explicit warning that maps directly onto ADE Standing Order 12: **never run mutated binaries against live host state** — run inside disposable test boundaries or CI runners only.
- **JavaScript / TypeScript (`107` files in `djbclark-ade`, Paseo/Pi plugins):** **`StrykerJS`** (`stryker-mutator/stryker-js`)<sup>[15](#R15)</sup> provides mature AST mutation with `--incremental` mode and TypeScript checker filtering (`@stryker-mutator/typescript-checker`). Works cleanly with Vitest/Jest; for `node --test` (`lib/ade-sign/`), it falls back to the generic `command` runner (slower because it lacks per-test coverage pruning).
- **Go (forked tools):** **`gremlins`** (`go-gremlins/gremlins`, Apache-2.0, v0.9+)<sup>[16](#R16)</sup> supports `--diff`, `--test-selection`, and `--confirm-kills` (rejecting flaky kills), and even ships an agent-loop plugin (`gremlins-agent-plugin`). Still `0.x` (flags can change between minors) and best scoped to small/medium modules or PR diffs.
- **Swift (`6` files in `djbclark-ade`, `sudo-secretspec` Swift SDK):** No mature mainstream mutation tester; rely on `swift test` + Thread/Address Sanitizers and `bin/ade-lint --lang swift`.

### 3. Coverage-Driven, Property-Based, Differential, and Runtime-Recording Tools

#### A. Low-Overhead Coverage & Diff-Scoped Coverage (`coverage.py` + `diff-cover`)

- **`coverage.py` `sys.monitoring` (`COVERAGE_CORE=sysmon`):**<sup>[9](#R09)[10](#R10)</sup> Python 3.12 introduced PEP 669 (`sys.monitoring`), slashing line-coverage overhead to **~5%** vs traditional `sys.settrace` (`ctrace`). Starting in `coverage.py` 7.11 (Oct 2025) on **Python 3.14+**, `sysmon` is the default core and supports **both line and branch coverage** (on Python 3.12/3.13, `sysmon` covers lines only and falls back to `ctrace` for branch coverage; `dynamic_context` is still unsupported under `sysmon` as of 2026)<sup>[10](#R10)</sup>.
- **Subprocess measurement is mandatory for ADE:** Because `80.6%` of ADE test files invoke `subprocess`, plain `pytest --cov` misses child Python processes. Note a recent breaking change: **`pytest-cov` 7 (Oct 2026) removed its automatic `.pth` subprocess hook**<sup>[12](#R12)</sup>. Modern `coverage.py` (7.18 docs) replaces it with `patch = subprocess` + `parallel = true` in coverage config (and `coverage combine` before reporting), which automatically instruments child processes launched via `subprocess`, `os.system()`, and `execv`/`spawnv` (tests that construct a scrubbed `env` dict must pass through `COVERAGE_PROCESS_START`)<sup>[11](#R11)</sup>.
- **`diff-cover` (`Bachmann1234/diff_cover`):**<sup>[25](#R25)</sup> Reads Cobertura XML (`coverage xml`) and `git diff origin/master`, reporting line and `--branch-coverage` strictly for **added/modified lines**. Running `pytest --cov` + `diff-cover` on *only the changed test file(s)* takes seconds locally and immediately flags untested branches added by an agent — without touching the 38-minute full suite.

#### B. Property-Based & Stateful Testing (`Hypothesis`) and Differential Testing

- **`Hypothesis` (`HypothesisWorks/hypothesis`, MPL-2.0):**<sup>[13](#R13)</sup> Generates adversarial boundary inputs (empty strings, NULs, lone surrogates, deep nesting, extreme integers, weird Unicode), shrinks failing inputs automatically to minimal counterexamples, and caches counterexamples in `.hypothesis/` for deterministic replay.
  - **`RuleBasedStateMachine`:** Generates arbitrary sequences of operations (`@rule`) and asserts invariants (`@invariant`) after every step — ideal for catching multi-step state bugs that single-call unit tests miss.
  - **`hypothesis write` (Ghostwriter):** Bootstraps round-trip, idempotence, and oracle property tests from function signatures.
- **High-value ADE targets for Hypothesis & differential testing:**
  1. **Security & parser boundaries:** `bin/adversary_marker.py` (Markdown fence stripping + marker parsing invariants: *no live BLOCK can ever be hidden by surrounding fences/quotes*), `claude/hooks/adversary_marker_gate.py` & `bin/ade-gh-guard` (shell/JSON scanning), and `lib/ade_lint/lang_config.py` (JSONC comment stripping, YAML alias/depth/sexagesimal limits, terminal control-char scrubbing).
  2. **Cross-language differential testing:** `bin/ade_sign.py` (Python) vs `lib/ade-sign/` (Node.js) RFC 8785 integer-only JCS canonicalization — generate random nested JSON structures with Hypothesis and assert byte-for-byte identical canonical output and identical Ed25519 verification verdicts across both runtimes.
  3. **Stateful workflows:** `bin/ade_claims.py` (claim/rebind/release/expiry invariants), `bin/ade_coord.py` (enrollment `max_revision` monotonicity), and `bin/ade_self_session.py` (succession chain acyclicity).
- **CI hygiene note:** Configure Hypothesis profiles (`max_examples=50` in default/PR runs, `derandomize=True` in CI, higher `max_examples=500` in scheduled nightly/local fuzzing) so property tests stay fast and never introduce CI flakiness.

#### C. Non-LLM Search-Based & Runtime-Recording Tools (Why Excluded)

- **Diffblue Cover, EvoSuite, Randoop:** All target **JVM/Java** codebases (Diffblue Cover pricing as of Dec 2026: Community free for 25 methods/mo, Teams \$30K/yr, JVM-only)<sup>[20](#R20)</sup>. Zero fit for ADE's Python/JS/Rust/Shell stack.
- **Pynguin (`se2p/pynguin`):**<sup>[21](#R21)</sup> Search-based Python unit-test generator (genetic algorithms). Remains a research tool sensitive to dynamic typing, subprocess I/O, and custom fixtures; outperformed substantially on real Python repos by coverage-guided LLMs (e.g., CoverUp) and fixture-aware approaches<sup>[3](#R03)[24](#R24)</sup>.
- **Kolo (`kolo.app`):**<sup>[19](#R19)</sup> As verified in Section II, Kolo **deleted all test generation in v3.0.0 (2026-04-09)**. Its current product is a fast Rust/`sys.monitoring` runtime tracer emitting `.kolo/traces/*.txt` for human/agent debugging. While interesting for diagnosing gnarly Django/Python apps, it does not generate tests and would introduce `.kolo/` + `.ignore` churn and tracing overhead across ADE's multi-process scripts without addressing our actual testing gaps.

### 4. PR & IDE Test Bots

- **CodeRabbit Finishing Touches (`docs.coderabbit.ai/finishing-touches/unit-test-generation`):**<sup>[17](#R17)[18](#R18)</sup>
  - Triggered on PRs via the `coderabbitai` `generate unit tests` comment command or Walkthrough checkbox; customizable via `.coderabbit.yaml` (`code_generation.unit_tests.path_instructions`).
  - Requires **Team Plan** + paid Agent credits (after eligible free first turns).
  - Delivers either a **separate PR** (CodeRabbit's recommended mode, where it watches GitHub Actions logs and pushes fix commits automatically) or a **commit on the existing PR branch**.
  - **Why it is a poor fit for `djbclark-ade`:**
    1. **Trust-boundary / merge-gate friction:** Under [code-review.md](code-review.md) rule 1 and `AGENTS.md` ("Master is PR-only"), an agent's own PR merges automatically once checks are green *only* while `djbclark` both authored the PR and pushed its head (`head_pusher_check`). Any commit pushed by `coderabbitai[bot]` (or a separate PR opened by `coderabbitai[bot]`) downgrades the PR to an **App-pushed / outside PR**, causing `adversary-marker` to fail closed until `djbclark` manually intervenes with an owner APPROVE comment or pushes a fresh owner commit after full re-review.
    2. **CI cost amplification:** CodeRabbit's separate-PR CI-fix loop relies on running the repo's GitHub Actions suite, reading failure logs, and pushing follow-up commits. With the full PR suite taking ~38–45 minutes per run, a 3-iteration bot fix loop burns ~2 hours of CI wall-clock time on one test PR.
    3. **Fixture & security rule drift:** CodeRabbit's sandbox does not enforce `djbclark-ade`'s `bgrun` / explicit-path-fake / `conftest.py` isolation rules unless heavily instructed in `.coderabbit.yaml`, and all bot output remains untrusted DATA (`code-review.md` rule 9).
- **ADE-Native Agent Loops (Local Paseo Workers + Harness Gate):**
  - `djbclark-ade` already runs frontier coding agents (Claude Code, Codex, Antigravity, Pi) inside claimed worktrees (`AGENTS.md` Standing Order 9) with full access to `AGENTS.md`, `tests/conftest.py`, `bin/ade-lint`, and `bin/pytest` — and already has a deterministic bounded loop design in [docs/ade-verifycmd.md](ade-verifycmd.md) (`max_attempts <= 3`, explicit `argv` list, `deadline` + `bgrun`, exit-code acceptance only).
  - Running a TestGen-LLM / ACH-style test-hardening pass inside an **ADE worker slice** keeps commits owner-pushed (preserving `head_pusher_check`), uses existing model routing ([model-routing.md](model-routing.md)) with zero new vendor credentials, runs against focused changed-file tests in seconds instead of 40-minute full CI, and enforces `tests/conftest.py` + `bin/ade-lint` before a PR is ever opened.

---

## V. Concrete ADE Fit, Placement, Gaps, and Risks

### A. Answering Issue #1320's Three Open Items

1. **Primary languages & test runners:**
   - **`djbclark-ade`:** Python 3 (`bin/pytest` -> `uv run --with pytest --with pyyaml python -m pytest`) is the overwhelming center of gravity (`345` test files, `324` non-test Python files/scripts). Secondary: Node.js (`node --test` on `lib/ade-sign/` and `.mjs` tests across `107` JS/TS files), plus `bin/ade-lint` covering Python, Shell, Workflows, JS/TS, Swift, and Config.
   - **Ops / `frdminc` repos:** Add Rust (`cargo test` / `cargo-mutants` in `frdminc/sudo-secretspec`), Swift (`swift test`), Go (`go test` / `gremlins`), and Shell/Nix. Recommendations therefore split cleanly into a Python core for `djbclark-ade` plus per-language mutation tools (`cargo-mutants`, `StrykerJS`, `gremlins`) for multi-language repos.
2. **Local vs IDE vs CI/PR placement (under CI-first, `bgrun`, and `dispatch-footer.md` rules 16/28/29):**
   - **Never run full-suite coverage, mutation testing, or LLM loops inside the required `pytest-linux` PR check** until `pytest-linux` wall time is cut well below 15 minutes.
   - **Local worker slice (under `bgrun`, focused changed-file scope):** Fast feedback loop — run `bgrun bin/pytest tests/test_<mod>.py` with `coverage.py` (`COVERAGE_CORE=sysmon`, `patch = subprocess`) + `diff-cover`, Hypothesis tests (fast profile), and targeted single-mutant checks (`-k`, under `timeout`, worktree-local scratch dir per rules 16 and 28). Note: per rule 29, **read-only review slices (`adversary`) must never run `load-watch ci decide DIR local` or trigger `sudo-ask`** — heavy mutation runs belong either in the build slice or in an async/manual CI job.
   - **IDE:** Keep IDE test generation ad-hoc/interactive only; ADE's multi-agent workflow is Paseo-orchestrated (`AGENTS.md`), so durable test-hardening discipline must live in CLI/CI/skill contracts rather than IDE-only buttons.
   - **CI (PR advisory + scheduled/manual batch):**
     - *Fast PR check (future):* Focused diff-coverage report on touched Python modules (seconds, advisory first).
     - *Scheduled / `workflow_dispatch` batch on `ubuntu-latest`:* Deep Hypothesis fuzzing (`max_examples=500`) and `mutmut` v3 / `cargo-mutants` mutation sweeps on high-churn security/routing modules — zero impact on PR merge latency or Mac load.
3. **Evaluated candidate tools:** Covered in full in the Section I Verdict Matrix and Sections II & IV.

### B. Gaps & Security / Trust-Boundary Risks

| Risk | Concrete Failure Mode in `djbclark-ade` | Required Guardrail |
|---|---|---|
| **Passing-oracle bug validation** | LLM loop "fixes" a failing generated test to match buggy code, locking a security bypass into CI<sup>[4](#R04)</sup> | Anchor prompts to specs (`docs/*.md`, schemas, fail-closed contracts); **never** auto-repair a failing assertion without flagging it for review; require mutant-kill verification or human/adversary sign-off |
| **Extensionless & subprocess blind spot** | `148` extensionless `bin/*` scripts and `80.6%` subprocess test files report 0% coverage or 0 mutants under naive in-process tools | Use `coverage.py` `patch = subprocess` + `parallel = true` + `coverage combine` (propagating `COVERAGE_PROCESS_START`); prefer extracting complex logic into importable `bin/*.py` / `lib/*.py` modules (already the pattern for `ade_claims.py`, `ade_self_session.py`, `ade_lint/`) |
| **Live host-state contamination** | Generated or mutated tests bypass `tests/conftest.py` or touch real `$HOME`, `launchd`, Paseo, or `sudo-secretspec` (cf. 2026-10-20 Cursor `-shm` incident, `adversary.md` rule 6; Standing Order 12) | Generated tests must live under `tests/` (inheriting `tests/conftest.py`), use explicit-path fakes only (`code-review.md` rule 2), and run under throwaway `HOME` / CI containers; never mutate privileged boundaries |
| **CI timeout & local Mac overload** | Adding tests or running parallel mutators pushes `pytest-linux` past 60 min or spikes Mac load outside `bgrun` (cf. 2026-10-23 load-30 incident) | Gate P0 CI sharding/parallelism *before* bulk test generation; enforce `bgrun` serial mutants locally (`dispatch-footer.md` rule 16) and worktree-local `mutants_dir` (rule 28) |
| **Third-party PR bot trust boundary** | Bot-pushed commits/PRs fail `head_pusher_check`, and bot prompts can echo prompt-injection payloads from untrusted PR diffs (`code-review.md` rules 1 & 9) | Keep test generation inside owner-pushed ADE worker branches; treat any external review bot output strictly as untrusted data |
| **Generated test bloat & flakiness** | LLM loops add slow, redundant, or timing-sensitive tests (e.g., real `sleep`, hardcoded PIDs like the `PID_MAX_LIMIT` flake fixed in queue Done #49) | Enforce TestGen-LLM's 3-stage filter: (1) passes `bin/ade-lint`, (2) passes `N>=3` consecutive runs with zero flakes, (3) strictly increases diff line/branch coverage **or** kills at least one surviving mutant |

---

## VI. Prioritized Next Steps (No Code Changes in This PR)

Each step below is an independent, reversible follow-up PR or operator-approved pilot:

1. **Step 1 — CI Headroom Prerequisite (`pytest-linux` speed-up):**
   - Trial `pytest-split` (e.g., 4-way matrix shards over `ubuntu-latest` with a lightweight `pytest-linux` aggregator job so branch-protection rulesets stay unchanged)<sup>[26](#R26)</sup> and/or a clean `pytest-xdist` (`-n auto`) CI trial as proposed in [ci-notes.md](ci-notes.md) §C.2.
   - *Exit criterion:* `pytest-linux` wall time drops from ~38–45 min to <12 min with zero flake regressions vs serial `master`.
2. **Step 2 — Diff-Scoped Coverage Pilot (Zero-LLM, Advisory):**
   - Prototype a small helper or `bin/pytest` opt-in mode (`--diff-cov` or companion script, checked with `tool-find` first) running `uv run --with pytest --with pyyaml --with coverage --with diff-cover` using `COVERAGE_CORE=sysmon` + `patch = subprocess` + `diff-cover --branch-coverage --compare-branch=origin/master` on changed Python files.
   - Run on 3–5 real PRs touching high-churn modules (`bin/ade_self_session.py`, `bin/route_agent.py`, `bin/ade_claims.py`) to measure actual diff-coverage baseline and subprocess coverage accuracy.
3. **Step 3 — Hypothesis Property & Differential Test Pilot:**
   - Add targeted Hypothesis tests (pinned via `uv run --with hypothesis`, `derandomize=True`, capped `max_examples`) on two highest-value surfaces:
     1. `bin/adversary_marker.py` (fail-closed fence/BLOCK invariants) and `lib/ade_lint/lang_config.py` (JSONC/YAML/TOML safety bounds).
     2. Differential RFC 8785 JCS parity between `bin/ade_sign.py` and `lib/ade-sign/`.
4. **Step 4 — Scoped Mutation Testing Pilot (`mutmut` v3 + `cargo-mutants`):**
   - Run an isolated, worktree-local `mutmut` v3 pilot (`process_isolation = "forkserver"`, `mutate_only_covered_lines = true`, `mutants_dir = ".mutmut-cache"`, gitignored) on one pure-Python security module (`bin/adversary_marker.py` or `lib/ade_lint/lang_config.py`) in a manual `workflow_dispatch` Linux job (not blocking PRs). Compare against `pytest-gremlins` on the same module.
   - Separately, propose a `--in-diff` `cargo-mutants` manual CI pilot for `frdminc/sudo-secretspec` (subject to Standing Order 11 operator approval since it is outside `djbclark-ade`).
5. **Step 5 — ADE-Native Filtered LLM Hardening Skill (TestGen-LLM + ACH Pattern):**
   - Once Steps 1–4 provide fast CI, diff-coverage data, and surviving-mutant lists, define a narrow, opt-in worker workflow/skill (built on [ade-verifycmd.md](ade-verifycmd.md)'s bounded harness loop) that:
     - Takes a single target `.py` module + its spec doc + uncovered diff lines or surviving mutants.
     - Generates candidate pytest tests using ADE's fixture rules (`tests/conftest.py`, explicit-path fakes).
     - Keeps a test **only if** it passes `bin/ade-lint`, passes 3 consecutive runs under `bgrun bin/pytest`, and strictly raises diff coverage or kills a surviving mutant — and **explicitly surfaces any failing candidate test to the human/adversary** as a potential real bug rather than silently "repairing" its assertion to pass.

---

## VII. Verified References

1. <a id="R01"></a> Alshahwan, N., Chheda, J., Finogenova, A., Gokkaya, B., Harman, M., Harper, I., Marginean, A., Sengupta, S., & Wang, E. (2024). *Automated Unit Test Improvement using Large Language Models at Meta* (TestGen-LLM). arXiv:2402.09171. https://arxiv.org/abs/2402.09171
2. <a id="R02"></a> Harman, M. et al. (2025). *Mutation-Guided LLM-based Test Generation at Meta* (ACH, FSE Companion '25). arXiv:2501.12862. https://arxiv.org/abs/2501.12862
3. <a id="R03"></a> Altmayer Pizzorno, J., & Berger, E. D. (2024; rev. 2025). *CoverUp: Coverage-Guided LLM-Based Test Generation*. UMass Amherst PLASMA. arXiv:2403.16218. https://arxiv.org/abs/2403.16218
4. <a id="R04"></a> Mathews, N. S., & Nagappan, M. (2024 / Jan 2026). *Design choices made by LLM-based test generators prevent them from finding bugs* (arXiv:2412.14137), published as *When AI-Generated Unit Tests Validate Bugs: The Risk of Faulty Assertions*, IEEE Software, vol. 43, no. 1, pp. 98–104 (DOI: 10.1109/MS.2025.3597574). https://arxiv.org/abs/2412.14137 and https://www.computer.org/csdl/magazine/so/2026/01/11122545/2965OYHXMsw
5. <a id="R05"></a> Qodo AI. `qodo-ai/qodo-cover` (formerly CodiumAI Cover-Agent) — README EOL notice (2025-06-15, commit `adcf55b`, AGPL-3.0). https://github.com/qodo-ai/qodo-cover
6. <a id="R06"></a> Hovmöller, A. *mutmut — Python mutation tester documentation* (v3.x: AST trampolines, `sys.monitoring` line mapping, `forkserver`, `mutate_only_covered_lines`, macOS `setproctitle`). https://mutmut.readthedocs.io/en/latest/ and https://github.com/boxed/mutmut
7. <a id="R07"></a> Lane, M. *pytest-gremlins — Fast-first mutation testing for pytest* (mutation switching, coverage guidance, caching, benchmarks). https://github.com/mikelane/pytest-gremlins and https://pypi.org/project/pytest-gremlins/
8. <a id="R08"></a> Sixty North. *Cosmic Ray: mutation testing for Python*. https://cosmic-ray.readthedocs.io/en/stable/ and https://github.com/sixty-north/cosmic-ray
9. <a id="R09"></a> Batchelder, N. *Coverage.py with sys.monitoring* (2023-12-27) & *Coverage at a crossroads* (2024-06-21). https://nedbatchelder.com/blog/202312/coveragepy_with_sysmonitoring and https://nedbatchelder.com/blog/202406/coverage_at_a_crossroads
10. <a id="R10"></a> Coverage.py documentation — *Change history* (`sysmon` branch coverage in 7.11+ on Python 3.14+, 7.17/7.18) and `coveragepy/coveragepy#2150` (`dynamic_context` gap under `sysmon`). https://coverage.readthedocs.io/en/latest/changes.html and https://github.com/coveragepy/coveragepy/issues/2150
11. <a id="R11"></a> Coverage.py 7.18.0 documentation — *Managing processes* (`patch = subprocess`, `COVERAGE_PROCESS_START`, `parallel = true`, `coverage combine`). https://coverage.readthedocs.io/en/latest/subprocess.html
12. <a id="R12"></a> `pytest-cov` 7.1.0 documentation — removal of automatic `.pth` subprocess hook from `pytest-cov 7`. https://pytest-cov.readthedocs.io/en/latest/readme.html
13. <a id="R13"></a> HypothesisWorks. *Hypothesis — Property-Based Testing for Python* (Ghostwriter, `RuleBasedStateMachine`, shrinking & replay DB). https://github.com/HypothesisWorks/hypothesis and https://hypothesis.readthedocs.io/en/latest/ghostwriter.html
14. <a id="R14"></a> Pool, M. (`sourcefrog`). *cargo-mutants — Mutation testing for Rust* (`--in-diff`, sharding, side-effect caution). https://mutants.rs/ and https://mutants.rs/in-diff.html
15. <a id="R15"></a> Stryker Mutator. *StrykerJS — Mutation testing for JavaScript and TypeScript*. https://stryker-mutator.io/ and https://github.com/stryker-mutator/stryker-js
16. <a id="R16"></a> Go Gremlins. *Gremlins — Mutation testing for Go* (`--diff`, `--test-selection`, `--confirm-kills`). https://github.com/go-gremlins/gremlins and https://gremlins.dev/
17. <a id="R17"></a> CodeRabbit Docs. *Finishing Touches overview* (Team Plan, Agent credits, sandboxed Coding Agent tasks). https://docs.coderabbit.ai/finishing-touches
18. <a id="R18"></a> CodeRabbit Docs. *Generate unit tests* (separate PR vs same-PR commit, CI log auto-fix, `.coderabbit.yaml` `path_instructions`). https://docs.coderabbit.ai/finishing-touches/unit-test-generation
19. <a id="R19"></a> Kolo Docs. *Changelog* — v3.0.0 (2026-04-09) breaking removal of all test generation commands/endpoints/UI and pivot to text-emitted runtime traces. https://docs.kolo.app/changelog/
20. <a id="R20"></a> Diffblue Cover product & 2026 pricing overview (JVM-only scope). https://www.diffblue.com/diffblue-cover/ and https://testeragents.com/pricing/diffblue-cover/
21. <a id="R21"></a> Lukasczyk, S., & Fraser, G. (2022). *Pynguin: Automated Unit Test Generation for Python*. ICSE Companion 2022 / arXiv:2202.05218. https://arxiv.org/abs/2202.05218
22. <a id="R22"></a> Gao, C. et al. (2026). *Enhancing Automated Unit Test Generation with Large Language Models: A Systematic Literature Review*. ACM Transactions on Software Engineering and Methodology (TOSEM), August 2026 (DOI: 10.1145/3802827). https://dl.acm.org/doi/10.1145/3802827
23. <a id="R23"></a> Dakhel, A. M., Nikanjam, A., Majdinasab, V., Khomh, F., & Desmarais, M. C. (2023/2024). *Effective Test Generation Using Pre-trained Large Language Models and Mutation Testing* (MuTAP). arXiv:2308.16557. https://arxiv.org/abs/2308.16557
24. <a id="R24"></a> *Bridging the Fixture Gap in Test Generation* (Fixturize, Jan 2026). arXiv:2601.06615. https://arxiv.org/pdf/2601.06615
25. <a id="R25"></a> Bachmann, M. `diff_cover` — diff-scoped line and branch coverage (`--branch-coverage`, Cobertura/lcov). https://github.com/Bachmann1234/diff_cover
26. <a id="R26"></a> WarpBuild & `pytest-split` — Sharding pytest suites across GitHub Actions runners. https://www.warpbuild.com/guides/pytest-parallel-test-sharding and https://github.com/jerry-git/pytest-split
